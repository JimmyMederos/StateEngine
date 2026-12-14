//! Claude Code stream-json `control_request` / `control_response` approval bridge.
use crate::harness::binding::{ApprovalDecision, PendingApproval};
use se_types::{Result, SeError};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub(super) const MAX_PENDING_APPROVALS: usize = 32;

pub(super) struct PendingClaudeApproval {
    pub request_id: String,
    pub input: Value,
    pub view: PendingApproval,
    pub responded: bool,
}

#[derive(Default)]
pub(super) struct ClaudeApprovals {
    entries: BTreeMap<String, PendingClaudeApproval>,
}

impl ClaudeApprovals {
    pub(super) fn observe_control_request(&mut self, line: &[u8]) -> bool {
        let Ok(value) = serde_json::from_slice::<Value>(line) else {
            return false;
        };
        if value.get("type").and_then(Value::as_str) != Some("control_request") {
            return false;
        }
        let Some(request_id) = value
            .get("request_id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty() && id.len() <= 256)
        else {
            return false;
        };
        let Some(req) = value.get("request").and_then(Value::as_object) else {
            return false;
        };
        if req.get("subtype").and_then(Value::as_str) != Some("can_use_tool") {
            return false;
        }
        let key = format!("claude:{request_id}");
        if self.entries.len() >= MAX_PENDING_APPROVALS || self.entries.contains_key(&key) {
            return false;
        }
        let raw_tool = req
            .get("tool_name")
            .or_else(|| req.get("display_name"))
            .and_then(Value::as_str)
            .unwrap_or("tool");
        let tool: String = se_types::terminal::line(raw_tool)
            .chars()
            .take(64)
            .collect();
        let input = req.get("input").cloned().unwrap_or_else(|| json!({}));
        let summary = describe_claude_tool(
            raw_tool,
            req.get("description").and_then(Value::as_str),
            &input,
        );
        let requested_at_us = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_micros()).ok())
            .unwrap_or(0);
        self.entries.insert(
            key.clone(),
            PendingClaudeApproval {
                request_id: request_id.to_owned(),
                input,
                view: PendingApproval {
                    harness_request_id: key,
                    tool,
                    summary,
                    requested_at_us,
                },
                responded: false,
            },
        );
        true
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
        reason: Option<&str>,
    ) -> Result<Vec<u8>> {
        let entry = self
            .entries
            .get_mut(harness_request_id)
            .filter(|e| !e.responded)
            .ok_or_else(|| {
                SeError::invalid(
                    "Claude approval",
                    "an active pending approval request on this session",
                )
            })?;
        let payload = match decision {
            ApprovalDecision::Approve => json!({
                "type": "control_response",
                "response": {
                    "subtype": "success",
                    "request_id": entry.request_id,
                    "response": {
                        "behavior": "allow",
                        "updatedInput": entry.input
                    }
                }
            }),
            ApprovalDecision::Deny => json!({
                "type": "control_response",
                "response": {
                    "subtype": "success",
                    "request_id": entry.request_id,
                    "response": {
                        "behavior": "deny",
                        "message": reason.filter(|s| !s.trim().is_empty()).unwrap_or("Denied by Owner.")
                    }
                }
            }),
        };
        let mut bytes = serde_json::to_vec(&payload)
            .map_err(|_| SeError::invalid("Claude control_response", "valid JSON"))?;
        bytes.push(b'\n');
        entry.responded = true;
        Ok(bytes)
    }
    pub(super) fn finish(&mut self, harness_request_id: &str) {
        self.entries.remove(harness_request_id);
    }
    pub(super) fn clear(&mut self) {
        self.entries.clear();
    }
}

fn describe_claude_tool(tool: &str, description: Option<&str>, input: &Value) -> String {
    let raw = input
        .get("command")
        .and_then(Value::as_str)
        .or_else(|| input.get("file_path").and_then(Value::as_str))
        .or_else(|| input.get("path").and_then(Value::as_str))
        .or(description)
        .unwrap_or(tool);
    crate::acp::sanitize_summary(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_control_request_and_response_round_trip() -> Result<()> {
        let mut queue = ClaudeApprovals::default();
        let req = json!({
            "type": "control_request",
            "request_id": "req-abc",
            "request": {
                "subtype": "can_use_tool",
                "tool_name": "Write",
                "description": "hello.txt",
                "input": {"file_path": "/tmp/hello.txt", "content": "hi"}
            }
        });
        assert!(queue.observe_control_request(&serde_json::to_vec(&req).unwrap_or_default()));
        let list = queue.list();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].harness_request_id, "claude:req-abc");
        assert_eq!(list[0].tool, "Write");
        assert!(list[0].summary.contains("hello.txt"));

        let allow_bytes =
            queue.begin_response("claude:req-abc", ApprovalDecision::Approve, None)?;
        let allow: Value =
            serde_json::from_slice(&allow_bytes).map_err(|_| SeError::invalid("json", "valid"))?;
        assert_eq!(allow["type"], "control_response");
        assert_eq!(allow["response"]["request_id"], "req-abc");
        assert_eq!(allow["response"]["response"]["behavior"], "allow");
        assert_eq!(
            allow["response"]["response"]["updatedInput"]["file_path"],
            "/tmp/hello.txt"
        );
        // Double-answering the same in-flight approval refuses.
        assert!(
            queue
                .begin_response("claude:req-abc", ApprovalDecision::Deny, None)
                .is_err()
        );
        queue.finish("claude:req-abc");
        assert!(!queue.has_pending());

        // Deny path with custom reason and clear() on turn completion.
        let req2 = json!({
            "type": "control_request",
            "request_id": "req-def",
            "request": {
                "subtype": "can_use_tool",
                "tool_name": "Bash",
                "input": {"command": "rm -rf /tmp/nope"}
            }
        });
        assert!(queue.observe_control_request(&serde_json::to_vec(&req2).unwrap_or_default()));
        let deny_bytes =
            queue.begin_response("claude:req-def", ApprovalDecision::Deny, Some("Nope"))?;
        let deny: Value =
            serde_json::from_slice(&deny_bytes).map_err(|_| SeError::invalid("json", "valid"))?;
        assert_eq!(deny["response"]["response"]["behavior"], "deny");
        assert_eq!(deny["response"]["response"]["message"], "Nope");
        queue.clear();
        assert!(!queue.has_pending());
        Ok(())
    }
}
