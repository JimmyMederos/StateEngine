//! Headless Codex app-server approval request parsing and response encoding.
use super::wire;
use crate::harness::binding::{ApprovalDecision, PendingApproval};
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

pub(super) fn matches_conversation(
    conversation: Option<&ProviderSessionId>,
    params: &Value,
) -> bool {
    let thread = params
        .get("threadId")
        .or_else(|| params.get("conversationId"))
        .and_then(Value::as_str);
    match (conversation, thread) {
        (Some(bound), Some(actual)) => bound.as_str() == actual,
        _ => false,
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

fn describe(method: &str, params: &Value) -> (String, String) {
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
    if let Some(root) = params.get("grantRoot").and_then(Value::as_str) {
        parts.push(format!("root: {root}"));
    }
    if let Some(reason) = params.get("reason").and_then(Value::as_str)
        && !reason.trim().is_empty()
    {
        parts.push(reason.trim().to_owned());
    }
    let raw = if parts.is_empty() {
        method.to_owned()
    } else {
        parts.join(" — ")
    };
    let summary = crate::acp::sanitize_summary(&raw);
    (tool.to_owned(), summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codex_approval_wire_formats_and_thread_scoping() -> Result<()> {
        let bound = ProviderSessionId::new("thread-1")?;
        let other_params = json!({"threadId": "thread-2", "command": "git status"});
        assert!(!matches_conversation(Some(&bound), &other_params));
        let own_params = json!({
            "threadId": "thread-1",
            "command": ["git", "commit", "-m", "hi"],
            "reason": "needs .git write"
        });
        assert!(matches_conversation(Some(&bound), &own_params));
        assert!(is_approval_method("item/commandExecution/requestApproval"));

        let cmd = parse(
            wire::RequestId::Number(7),
            "item/commandExecution/requestApproval".into(),
            own_params,
        )?;
        assert_eq!(cmd.view.tool, "command");
        assert!(cmd.view.summary.contains("git commit -m hi"));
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
}
