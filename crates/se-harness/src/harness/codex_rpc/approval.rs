//! Headless Codex app-server approval request parsing and response encoding.
use super::wire;
use crate::{
    harness::binding::{ApprovalDecision, ApprovalSummary, PendingApproval},
    tool_capture::{
        approval_request::{Asked, CallNotes},
        coverage,
        redact::sanitize_whole,
    },
};
use se_core::ops::ApprovalGrant;
use se_types::{ProviderSessionId, Result, SeError};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const MAX_PENDING_APPROVALS: usize = 32;

struct PendingCodexApproval {
    rpc_id: wire::RequestId,
    method: String,
    params: Value,
    view: PendingApproval,
    responded: bool,
}

/// Parked requests by StateEngine's own sequence. Codex may use an RPC ID again
/// once a request settled, so that ID never names a request here.
#[derive(Default)]
pub(super) struct CodexApprovals {
    entries: BTreeMap<String, PendingCodexApproval>,
    /// Survives `clear`: no key is ever handed out twice.
    next_approval_seq: u64,
}

impl CodexApprovals {
    /// Hold a request for the Owner. False when the queue is full and nothing was
    /// parked, so the caller refuses this RPC ID. An ID that is still open is an
    /// error instead: a refusal would answer the open request.
    pub(super) fn park(
        &mut self,
        rpc_id: &wire::RequestId,
        method: String,
        params: Value,
    ) -> Result<bool> {
        if self.entries.values().any(|e| &e.rpc_id == rpc_id) {
            return Err(SeError::invalid(
                "Codex approval queue",
                "a unique approval request ID; duplicate open request cannot be silently dropped",
            ));
        }
        if self.entries.len() >= MAX_PENDING_APPROVALS {
            return Ok(false);
        }
        self.next_approval_seq = self.next_approval_seq.checked_add(1).ok_or_else(|| {
            SeError::invalid("Codex approval queue", "an unused approval sequence number")
        })?;
        let key = format!("codex:{}", self.next_approval_seq);
        let entry = parse(key.clone(), rpc_id.clone(), method, params);
        self.entries.insert(key, entry);
        Ok(true)
    }

    /// Codex settled the open request with this RPC ID itself.
    pub(super) fn settled(&mut self, rpc_id: &wire::RequestId) -> bool {
        let open = self.entries.len();
        self.entries.retain(|_, e| &e.rpc_id != rpc_id);
        self.entries.len() < open
    }

    pub(super) fn list(&self) -> Vec<PendingApproval> {
        self.entries
            .values()
            .filter(|e| !e.responded)
            .map(|e| e.view.clone())
            .collect()
    }

    pub(super) fn has_pending(&self) -> bool {
        self.entries.values().any(|e| !e.responded)
    }

    pub(super) fn begin_response(
        &mut self,
        harness_request_id: &str,
        decision: ApprovalDecision,
    ) -> Result<Vec<u8>> {
        let entry = self
            .entries
            .get_mut(harness_request_id)
            .filter(|e| !e.responded)
            .ok_or_else(|| {
                SeError::invalid(
                    "Codex approval",
                    "an active pending approval request on this session",
                )
            })?;
        let frame = encode_response(entry, decision)?;
        entry.responded = true;
        Ok(frame)
    }

    pub(super) fn rollback(&mut self, harness_request_id: &str) {
        if let Some(entry) = self.entries.get_mut(harness_request_id) {
            entry.responded = false;
        }
    }

    pub(super) fn finish(&mut self, harness_request_id: &str) {
        self.entries.remove(harness_request_id);
    }

    pub(super) fn clear(&mut self) {
        self.entries.clear();
    }
}

pub(super) fn is_approval_method(method: &str) -> bool {
    matches!(
        method,
        "item/commandExecution/requestApproval"
            | "item/fileChange/requestApproval"
            | "item/permissions/requestApproval"
            | "execCommandApproval"
            | "applyPatchApproval"
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ConversationMatch {
    Matches,
    Foreign,
    Missing,
}

pub(super) fn classify_conversation(
    conversation: Option<&ProviderSessionId>,
    params: &Value,
) -> ConversationMatch {
    let thread = params
        .get("threadId")
        .or_else(|| params.get("conversationId"))
        .and_then(Value::as_str);
    match (conversation, thread) {
        (Some(bound), Some(actual)) if bound.as_str() == actual => ConversationMatch::Matches,
        (_, Some(_)) => ConversationMatch::Foreign,
        _ => ConversationMatch::Missing,
    }
}

fn parse(
    key: String,
    rpc_id: wire::RequestId,
    method: String,
    params: Value,
) -> PendingCodexApproval {
    let grant = match method.as_str() {
        // Codex holds these until the turn ends; see `encode_response`.
        "item/permissions/requestApproval" => ApprovalGrant::PERMISSIONS_FOR_TURN,
        _ => ApprovalGrant::ONE_CALL,
    };
    let (tool, summary) = describe(&method, &params);
    let requested_at_us = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_micros()).ok())
        .unwrap_or(0);
    PendingCodexApproval {
        rpc_id,
        method,
        params,
        view: PendingApproval {
            harness_request_id: key,
            tool,
            summary,
            grant,
            requested_at_us,
        },
        responded: false,
    }
}

fn encode_response(entry: &PendingCodexApproval, decision: ApprovalDecision) -> Result<Vec<u8>> {
    let result = match entry.method.as_str() {
        "item/commandExecution/requestApproval" | "item/fileChange/requestApproval" => {
            let word = match decision {
                ApprovalDecision::Approve => "accept",
                ApprovalDecision::Deny => "decline",
            };
            json!({ "decision": word })
        }
        "item/permissions/requestApproval" => match decision {
            ApprovalDecision::Approve => json!({
                "permissions": entry.params.get("permissions").cloned().unwrap_or_else(|| json!({})),
                "scope": "turn"
            }),
            ApprovalDecision::Deny => json!({
                "permissions": {},
                "scope": "turn"
            }),
        },
        "execCommandApproval" | "applyPatchApproval" => {
            let word = match decision {
                ApprovalDecision::Approve => "approved",
                ApprovalDecision::Deny => "denied",
            };
            json!({ "decision": word })
        }
        _ => {
            return Err(SeError::invalid(
                "Codex approval",
                "a recognized Codex approval request method",
            ));
        }
    };
    wire::response(&entry.rpc_id, result)
}

/// Pointer to the part of the request that says what a yes allows, when Codex
/// left it out. Codex names a file change by item ID alone when it sent the
/// edit earlier, and may ask for a command with nothing but a reason.
fn missing_action(tool: &str, params: &Value) -> Option<&'static str> {
    match tool {
        "command" => command_line(params)
            .is_none()
            .then_some("/raw_input/command"),
        // A path without a change under it still names the file.
        "file_change" => changed_files(params)
            .is_empty()
            .then_some("/raw_input/fileChanges"),
        "permissions" => params
            .get("permissions")
            .is_none_or(|asked| !asked.is_object() || coverage::says_nothing(asked))
            .then_some("/raw_input/permissions"),
        _ => None,
    }
}

/// The command's words on one line; none when no word holds any text.
fn command_line(params: &Value) -> Option<String> {
    let line = match params.get("command")? {
        Value::String(text) => text.clone(),
        Value::Array(words) => {
            let words: Vec<&str> = words.iter().filter_map(Value::as_str).collect();
            words.join(" ")
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Object(_) => return None,
    };
    (!line.trim().is_empty()).then_some(line)
}

/// Every path a file change names, as a map key or as an entry's `path`.
fn changed_files(params: &Value) -> Vec<&str> {
    let mut paths: Vec<&str> = Vec::new();
    for key in ["fileChanges", "changes"] {
        match params.get(key) {
            Some(Value::Object(files)) => paths.extend(files.keys().map(String::as_str)),
            Some(Value::Array(changes)) => {
                paths.extend(
                    changes
                        .iter()
                        .filter_map(|change| change.get("path")?.as_str()),
                );
            }
            _ => {}
        }
    }
    paths.retain(|path| !path.trim().is_empty());
    paths
}

fn describe(method: &str, params: &Value) -> (String, ApprovalSummary) {
    let tool = match method {
        "item/commandExecution/requestApproval" | "execCommandApproval" => "command",
        "item/fileChange/requestApproval" | "applyPatchApproval" => "file_change",
        "item/permissions/requestApproval" => "permissions",
        _ => "tool",
    };
    let mut parts = Vec::new();
    parts.extend(command_line(params));
    if let Some(perms) = params.get("permissions") {
        let perm_summary = summarize_permissions(perms);
        if !perm_summary.is_empty() {
            parts.push(perm_summary);
        }
    }
    let files = summarize_file_paths(params);
    if !files.is_empty() {
        parts.push(format!("files: {files}"));
    }
    if let Some(root) = params.get("grantRoot").and_then(Value::as_str) {
        parts.push(format!("root: {root}"));
    }
    if let Some(reason) = params.get("reason").and_then(Value::as_str)
        && !reason.trim().is_empty()
    {
        parts.push(reason.trim().to_owned());
    }
    let named = !parts.is_empty();
    let raw = if named {
        parts.join(" — ")
    } else {
        method.to_owned()
    };
    let (text, whole) = sanitize_whole(&raw);
    let summary = Asked {
        tool: &json!({"name": method, "kind": tool, "rawInput": params}),
        policy_reason: None,
        prioritized: &[],
        flagged: &[],
        unsent: missing_action(tool, params),
        call: CallNotes::default(),
    }
    .present(text, whole && named && shows_every_param(params));
    (tool.to_owned(), summary)
}

/// Whether the summary quotes each parameter in full. Permissions, file
/// changes and the working folder are never quoted whole.
fn shows_every_param(params: &Value) -> bool {
    params.as_object().is_some_and(|fields| {
        fields.iter().all(|(key, value)| {
            coverage::is_empty(value)
                || match key.as_str() {
                    // Protocol bookkeeping, not part of what the tool would do.
                    "threadId" | "conversationId" | "turnId" | "itemId" | "callId"
                    | "approvalId" | "startedAtMs" => true,
                    "command" => coverage::joins_clearly(value),
                    "reason" | "grantRoot" => value.is_string(),
                    _ => false,
                }
        })
    })
}

fn summarize_permissions(perms: &Value) -> String {
    let Some(obj) = perms.as_object() else {
        return String::new();
    };
    let mut items = Vec::new();
    if let Some(net) = obj.get("network")
        && !net.is_null()
    {
        if net.get("enabled").and_then(Value::as_bool) == Some(true) {
            items.push("network=enabled".to_owned());
        } else {
            items.push(format!("network={net}"));
        }
    }
    if let Some(fs) = obj.get("fileSystem").and_then(Value::as_object) {
        for key in ["write", "read"] {
            if let Some(paths) = fs.get(key).and_then(Value::as_array) {
                let all: Vec<&str> = paths.iter().filter_map(Value::as_str).collect();
                if !all.is_empty() {
                    items.push(format!("fs.{key}=[{}]", join_capped(&all, 4)));
                }
            }
        }
    }
    for (k, v) in obj {
        if !matches!(k.as_str(), "network" | "fileSystem") && !v.is_null() {
            items.push(format!("{k}={v}"));
        }
    }
    items.join("; ")
}

fn join_capped(items: &[&str], limit: usize) -> String {
    if items.len() <= limit {
        return items.join(", ");
    }
    format!(
        "{} (+{} more)",
        items[..limit].join(", "),
        items.len() - limit
    )
}

fn summarize_file_paths(params: &Value) -> String {
    let mut paths = changed_files(params);
    if let Some(arr) = params.get("paths").and_then(Value::as_array) {
        for item in arr {
            if let Some(p) = item.as_str() {
                paths.push(p);
            }
        }
    }
    join_capped(&paths, 4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codex_approval_wire_formats_and_thread_scoping() -> Result<()> {
        let bound = ProviderSessionId::new("thread-1")?;
        let other_params = json!({"threadId": "thread-2", "command": "git status"});
        assert_eq!(
            classify_conversation(Some(&bound), &other_params),
            ConversationMatch::Foreign
        );
        let own_params = json!({
            "threadId": "thread-1",
            "command": ["git", "commit", "-m", "hi"],
            "reason": "needs .git write"
        });
        assert_eq!(
            classify_conversation(Some(&bound), &own_params),
            ConversationMatch::Matches
        );
        assert!(is_approval_method("item/commandExecution/requestApproval"));

        let cmd = parse(
            "codex:1".into(),
            wire::RequestId::Number(7),
            "item/commandExecution/requestApproval".into(),
            own_params,
        );
        assert_eq!(cmd.view.tool, "command");
        assert!(cmd.view.summary.text.contains("git commit -m hi"));
        assert!(cmd.view.summary.complete);
        let allow: Value =
            serde_json::from_slice(&encode_response(&cmd, ApprovalDecision::Approve)?)
                .map_err(|_| SeError::invalid("json", "valid"))?;
        assert_eq!(allow["id"], 7);
        assert_eq!(allow["result"]["decision"], "accept");
        let deny: Value = serde_json::from_slice(&encode_response(&cmd, ApprovalDecision::Deny)?)
            .map_err(|_| SeError::invalid("json", "valid"))?;
        assert_eq!(deny["result"]["decision"], "decline");

        let perm = parse(
            "codex:2".into(),
            wire::RequestId::Text("p-1".into()),
            "item/permissions/requestApproval".into(),
            json!({"threadId": "thread-1", "permissions": {"network": {"enabled": true}}}),
        );
        let p_allow: Value =
            serde_json::from_slice(&encode_response(&perm, ApprovalDecision::Approve)?)
                .map_err(|_| SeError::invalid("json", "valid"))?;
        assert_eq!(p_allow["result"]["scope"], "turn");
        assert_eq!(p_allow["result"]["permissions"]["network"]["enabled"], true);
        let p_deny: Value =
            serde_json::from_slice(&encode_response(&perm, ApprovalDecision::Deny)?)
                .map_err(|_| SeError::invalid("json", "valid"))?;
        assert_eq!(p_deny["result"]["permissions"], json!({}));
        Ok(())
    }

    #[test]
    fn codex_permissions_and_file_change_summaries_include_requested_details() -> Result<()> {
        let bound = ProviderSessionId::new("thread-1")?;
        let missing = json!({"command": "echo hi"});
        assert_eq!(
            classify_conversation(Some(&bound), &missing),
            ConversationMatch::Missing
        );
        // Before a connection binds its own conversation, any thread-scoped request
        // belongs to another session on the shared app-server and must be Foreign.
        assert_eq!(
            classify_conversation(None, &json!({"threadId": "thread-2"})),
            ConversationMatch::Foreign
        );
        let perm = parse(
            "codex:1".into(),
            wire::RequestId::Number(7),
            "item/permissions/requestApproval".into(),
            json!({
                "threadId": "thread-1",
                "permissions": {
                    "network": {"enabled": true},
                    "fileSystem": {"write": ["/workspace/out.txt"]}
                },
                "reason": "Need network and write"
            }),
        );
        assert!(
            perm.view.summary.text.contains("network=enabled"),
            "{}",
            perm.view.summary.text
        );
        assert!(
            perm.view
                .summary
                .text
                .contains("fs.write=[/workspace/out.txt]"),
            "{}",
            perm.view.summary.text
        );

        let fc = parse(
            "codex:2".into(),
            wire::RequestId::Number(8),
            "item/fileChange/requestApproval".into(),
            json!({
                "threadId": "thread-1",
                "fileChanges": {"src/main.rs": {"kind": "update"}},
                "grantRoot": "/workspace"
            }),
        );
        assert!(!fc.view.summary.complete && fc.view.summary.request_complete());
        let bare = parse(
            "codex:3".into(),
            wire::RequestId::Number(9),
            "item/fileChange/requestApproval".into(),
            json!({"threadId": "thread-1", "itemId": "item-1", "reason": "edit"}),
        );
        assert!(!bare.view.summary.complete, "Codex never sent the changes");
        assert!(!bare.view.summary.request_complete());
        assert!(
            fc.view.summary.text.contains("src/main.rs"),
            "{}",
            fc.view.summary.text
        );
        assert!(
            fc.view.summary.text.contains("root: /workspace"),
            "{}",
            fc.view.summary.text
        );
        Ok(())
    }

    /// Protects: an answer to a settled request never reaches the one that took
    /// its RPC ID, one RPC ID holds one open request, and no key comes back.
    #[test]
    fn a_reused_codex_rpc_id_is_a_new_approval() -> Result<()> {
        let mut queue = CodexApprovals::default();
        let id = wire::RequestId::Number(7);
        let method = "item/commandExecution/requestApproval";
        let ask = |command: &str| json!({"threadId": "t", "command": command});
        assert!(queue.park(&id, method.into(), ask("echo safe"))?);
        let duplicate = queue.park(&id, method.into(), ask("rm -rf /"));
        assert!(duplicate.is_err(), "a refusal would answer the open one");
        let open = queue.list();
        assert_eq!(open.len(), 1, "an open RPC ID takes no second request");
        assert_eq!(open[0].harness_request_id, "codex:1");
        assert_eq!(open[0].summary.text, "echo safe");

        assert!(queue.settled(&id));
        assert!(queue.park(&id, method.into(), ask("rm -rf /"))?);
        assert!(
            queue
                .begin_response("codex:1", ApprovalDecision::Approve)
                .is_err()
        );
        queue.rollback("codex:1");
        queue.finish("codex:1");
        let open = queue.list();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].harness_request_id, "codex:2");
        assert_eq!(open[0].summary.text, "rm -rf /");

        let _ = queue.begin_response("codex:2", ApprovalDecision::Deny)?;
        assert!(!queue.has_pending());
        queue.finish("codex:2");
        assert!(queue.park(&id, method.into(), ask("ls"))?);
        queue.clear();
        assert!(queue.park(&id, method.into(), ask("ls"))?);
        assert_eq!(queue.list()[0].harness_request_id, "codex:4");
        Ok(())
    }

    /// Protects: only a new RPC ID is refused when the queue is full; an open one
    /// is an error even then, and its request can still be answered.
    #[test]
    fn a_full_codex_queue_refuses_new_ids_and_never_an_open_one() -> Result<()> {
        let mut queue = CodexApprovals::default();
        let method = "item/commandExecution/requestApproval";
        let ask = || json!({"threadId": "t", "command": "ls"});
        for n in 0..32 {
            assert!(queue.park(&wire::RequestId::Number(n), method.into(), ask())?);
        }
        assert_eq!(queue.list().len(), MAX_PENDING_APPROVALS);
        assert!(!queue.park(&wire::RequestId::Number(32), method.into(), ask())?);
        let open = wire::RequestId::Number(0);
        assert!(queue.park(&open, method.into(), ask()).is_err());
        assert_eq!(queue.list().len(), MAX_PENDING_APPROVALS);

        let sent = queue.begin_response("codex:1", ApprovalDecision::Approve)?;
        let sent: Value =
            serde_json::from_slice(&sent).map_err(|_| SeError::invalid("json", "valid"))?;
        assert_eq!(sent["id"], 0);
        assert_eq!(sent["result"]["decision"], "accept");
        Ok(())
    }

    /// Protects: a value of the wrong type, or one that is empty further down,
    /// never passes for a command, a file change or a permission.
    #[test]
    fn codex_actions_that_name_nothing_are_missing() {
        let nothing = [
            (
                "command",
                "command",
                json!([
                    null, "", " \n", [], ["", " "], false, 0, {}, {"a": "b"}, [123], [[""]], [["ls"]]
                ]),
            ),
            (
                "file_change",
                "fileChanges",
                json!([
                    null, {}, {"": {}}, {"   ": {}}, [], [{"path": ""}], [{"path": 1}], [{}],
                    [null], ["a"], "a", false, 0
                ]),
            ),
            (
                "permissions",
                "permissions",
                json!([
                    null, {}, {"network": null}, {"network": {"enabled": null}},
                    {"fileSystem": {"write": []}}, {"fileSystem": {"read": [], "write": ["  "]}},
                    {"a": [[{"b": [{}]}]]}, [], ["network"], "network", false, 0
                ]),
            ),
        ];
        for (tool, key, values) in nothing {
            let gap = format!("/raw_input/{key}");
            for value in values.as_array().into_iter().flatten() {
                let params = json!({key: value});
                assert_eq!(missing_action(tool, &params), Some(&*gap), "{params}");
            }
        }
        for (tool, params) in [
            ("command", json!({"command": ["", "ls"]})),
            ("file_change", json!({"fileChanges": {"a": null}})),
            ("file_change", json!({"changes": {"a": {}}})),
            ("file_change", json!({"changes": [{}, {"path": "a"}]})),
            (
                "permissions",
                json!({"permissions": {"network": {"enabled": false}}}),
            ),
            (
                "permissions",
                json!({"permissions": {"fileSystem": {"read": ["", "/o"]}}}),
            ),
        ] {
            assert_eq!(missing_action(tool, &params), None, "{params}");
        }
    }

    /// Protects: a request without the command, changes or permissions it asks
    /// for never looks complete, and each kind says what a yes grants.
    #[test]
    fn codex_requests_name_a_missing_action_and_say_what_a_yes_grants() {
        const COMMAND: &str = "item/commandExecution/requestApproval";
        const PERMISSIONS: &str = "item/permissions/requestApproval";
        let network = json!({"network": {"enabled": true}});
        let cases = [
            (COMMAND, json!({}), Some("/raw_input/command")),
            (COMMAND, json!({"command": ""}), Some("/raw_input/command")),
            (
                COMMAND,
                json!({"command": " \n"}),
                Some("/raw_input/command"),
            ),
            (COMMAND, json!({"command": []}), Some("/raw_input/command")),
            (
                COMMAND,
                json!({"command": ["", " "]}),
                Some("/raw_input/command"),
            ),
            (
                COMMAND,
                json!({"command": null}),
                Some("/raw_input/command"),
            ),
            ("execCommandApproval", json!({}), Some("/raw_input/command")),
            (COMMAND, json!({"command": "ls"}), None),
            ("execCommandApproval", json!({"command": ["ls"]}), None),
            (
                "applyPatchApproval",
                json!({"fileChanges": {}}),
                Some("/raw_input/fileChanges"),
            ),
            (
                "applyPatchApproval",
                json!({"fileChanges": {"a": {}}}),
                None,
            ),
            (PERMISSIONS, json!({}), Some("/raw_input/permissions")),
            (
                PERMISSIONS,
                json!({"permissions": {}}),
                Some("/raw_input/permissions"),
            ),
            (
                PERMISSIONS,
                json!({"permissions": {"network": null}}),
                Some("/raw_input/permissions"),
            ),
            (PERMISSIONS, json!({"permissions": network}), None),
        ];
        for (method, mut params, gap) in cases {
            params["itemId"] = json!("item-1");
            params["reason"] = json!("needed for the build");
            let id = wire::RequestId::Number(1);
            let view = parse("codex:1".into(), id, method.into(), params.clone()).view;
            let summary = &view.summary;
            assert_eq!(
                summary.request_complete(),
                gap.is_none(),
                "{method} {params}"
            );
            assert!(gap.is_none() || !summary.complete, "{method} {params}");
            let named = summary
                .request
                .omitted
                .first()
                .map(|gap| gap.field.as_str());
            assert_eq!(named, gap, "{method} {params}");
            let grant = if method == PERMISSIONS {
                ApprovalGrant::PERMISSIONS_FOR_TURN
            } else {
                ApprovalGrant::ONE_CALL
            };
            assert_eq!(view.grant, grant, "{method}");
        }
    }
}
