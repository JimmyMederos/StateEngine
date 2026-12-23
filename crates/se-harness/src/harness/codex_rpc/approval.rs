//! Headless Codex app-server approval request parsing and response encoding.
use super::wire;
use crate::{
    harness::binding::{ApprovalDecision, ApprovalSummary, PendingApproval},
    tool_capture::{approval_request::Asked, coverage, redact::sanitize_whole},
};
use se_types::{ProviderSessionId, Result, SeError};
use serde_json::{Value, json};

pub(super) const MAX_PENDING_APPROVALS: usize = 32;

pub(super) struct PendingCodexApproval {
    pub rpc_id: wire::RequestId,
    pub method: String,
    pub params: Value,
    pub view: PendingApproval,
    pub responded: bool,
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

pub(super) fn request_key(id: &wire::RequestId) -> String {
    match id {
        wire::RequestId::Number(n) => format!("codex:n:{n}"),
        wire::RequestId::Text(s) => format!("codex:s:{s}"),
    }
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

pub(super) fn parse(
    rpc_id: wire::RequestId,
    method: String,
    params: Value,
) -> Result<PendingCodexApproval> {
    let key = request_key(&rpc_id);
    let (tool, summary) = describe(&method, &params);
    let requested_at_us = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_micros()).ok())
        .unwrap_or(0);
    Ok(PendingCodexApproval {
        rpc_id,
        method,
        params,
        view: PendingApproval {
            harness_request_id: key,
            tool,
            summary,
            requested_at_us,
        },
        responded: false,
    })
}

pub(super) fn encode_response(
    entry: &PendingCodexApproval,
    decision: ApprovalDecision,
) -> Result<Vec<u8>> {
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

fn describe(method: &str, params: &Value) -> (String, ApprovalSummary) {
    let tool = match method {
        "item/commandExecution/requestApproval" | "execCommandApproval" => "command",
        "item/fileChange/requestApproval" | "applyPatchApproval" => "file_change",
        "item/permissions/requestApproval" => "permissions",
        _ => "tool",
    };
    let mut parts = Vec::new();
    if let Some(cmd) = params.get("command") {
        if let Some(s) = cmd.as_str() {
            parts.push(s.to_owned());
        } else if let Some(arr) = cmd.as_array() {
            let joined: Vec<&str> = arr.iter().filter_map(Value::as_str).collect();
            if !joined.is_empty() {
                parts.push(joined.join(" "));
            }
        }
    }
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
    // Codex names a file change by item ID alone when it sent the edit earlier.
    let changes_unsent = tool == "file_change"
        && ["fileChanges", "changes"]
            .iter()
            .all(|key| params.get(key).is_none_or(coverage::is_empty));
    let summary = Asked {
        tool: &json!({"name": method, "kind": tool, "rawInput": params}),
        policy_reason: None,
        prioritized: &[],
        flagged: &[],
        unsent: changes_unsent.then_some("/raw_input/fileChanges"),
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
    let mut paths = Vec::new();
    for key in ["fileChanges", "changes"] {
        if let Some(map) = params.get(key).and_then(Value::as_object) {
            paths.extend(map.keys().map(String::as_str));
        } else if let Some(arr) = params.get(key).and_then(Value::as_array) {
            for item in arr {
                if let Some(p) = item.get("path").and_then(Value::as_str) {
                    paths.push(p);
                }
            }
        }
    }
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
            wire::RequestId::Number(7),
            "item/commandExecution/requestApproval".into(),
            own_params,
        )?;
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
            wire::RequestId::Text("p-1".into()),
            "item/permissions/requestApproval".into(),
            json!({"threadId": "thread-1", "permissions": {"network": {"enabled": true}}}),
        )?;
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
        )?;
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
            wire::RequestId::Number(8),
            "item/fileChange/requestApproval".into(),
            json!({
                "threadId": "thread-1",
                "fileChanges": {"src/main.rs": {"kind": "update"}},
                "grantRoot": "/workspace"
            }),
        )?;
        assert!(!fc.view.summary.complete && fc.view.summary.request_complete());
        let bare = parse(
            wire::RequestId::Number(9),
            "item/fileChange/requestApproval".into(),
            json!({"threadId": "thread-1", "itemId": "item-1", "reason": "edit"}),
        )?;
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
}
