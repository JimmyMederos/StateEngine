//! Claude Code stream-json `control_request` / `control_response` approval bridge.
use crate::{
    harness::binding::{ApprovalDecision, ApprovalSummary, PendingApproval},
    tool_capture::{
        approval_request::Asked,
        coverage,
        redact::{sanitize_whole, scrub_text},
        summary::{Described, Shown},
    },
};
use se_types::{Result, SeError};
use serde_json::{Map, Value, json};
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
    pub(super) fn observe_control_request(&mut self, line: &[u8]) -> Result<bool> {
        let Ok(value) = serde_json::from_slice::<Value>(line) else {
            return Ok(false);
        };
        if value.get("type").and_then(Value::as_str) != Some("control_request") {
            return Ok(false);
        }
        let Some(request_id) = value
            .get("request_id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty() && id.len() <= 256)
        else {
            return Ok(false);
        };
        let Some(req) = value.get("request").and_then(Value::as_object) else {
            return Ok(false);
        };
        if req.get("subtype").and_then(Value::as_str) != Some("can_use_tool") {
            return Ok(false);
        }
        let key = format!("claude:{request_id}");
        if self.entries.contains_key(&key) {
            return Err(SeError::invalid(
                "Claude approval queue",
                "a unique control_request ID; duplicate request cannot be silently dropped",
            ));
        }
        if self.entries.len() >= MAX_PENDING_APPROVALS {
            return Err(SeError::invalid(
                "Claude approval queue",
                "at most 32 simultaneous pending approvals; answer open approvals before continuing",
            ));
        }
        let raw_tool = req
            .get("tool_name")
            .or_else(|| req.get("display_name"))
            .and_then(Value::as_str)
            .unwrap_or("tool");
        let tool: String = se_types::terminal::line(&scrub_text(raw_tool))
            .chars()
            .take(64)
            .collect();
        let input = req.get("input").cloned().unwrap_or_else(|| json!({}));
        let summary = describe_request(req, raw_tool, &tool);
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
        Ok(true)
    }
    pub(super) fn observe_control_cancel(&mut self, line: &[u8]) -> bool {
        let Ok(value) = serde_json::from_slice::<Value>(line) else {
            return false;
        };
        if value.get("type").and_then(Value::as_str) != Some("control_cancel_request") {
            return false;
        }
        let Some(request_id) = value.get("request_id").and_then(Value::as_str) else {
            return false;
        };
        self.entries
            .remove(&format!("claude:{request_id}"))
            .is_some()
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

fn describe_request(req: &Map<String, Value>, tool: &str, label: &str) -> ApprovalSummary {
    let filled = |value: &Value| value.as_str().is_some_and(|text| !text.trim().is_empty());
    let input = |key: &str| req.get("input")?.get(key).filter(|v| filled(v))?.as_str();
    let (raw, shown) = if let Some(command) = input("command") {
        // Only this exact field: a `cmd` beside it may hold another command.
        (command, Shown::field("command"))
    } else if let Some(path) = input("file_path").or_else(|| input("path")) {
        let shown = Shown {
            paths: vec![path.trim().to_owned()],
            ..Shown::default()
        };
        (path, shown)
    } else {
        let description = req.get("description").filter(|v| filled(v));
        let raw = description.and_then(Value::as_str).unwrap_or(tool);
        (raw, Shown::default())
    };
    let (text, whole) = sanitize_whole(raw);
    let asked = Value::Object(shared_fields(req));
    let described = Described { text, whole, shown };
    let complete = coverage::shows_everything(&asked, &described, label);
    Asked {
        tool: &asked,
        policy_reason: None,
        prioritized: &[],
        flagged: &[],
        unsent: None,
    }
    .present(described.text, complete)
}

/// The request under the field names every harness shares. A field that already
/// has the shared name of another keeps its value under a marked name.
fn shared_fields(req: &Map<String, Value>) -> Map<String, Value> {
    const SHARED: [(&str, &str); 3] = [
        ("tool_name", "name"),
        ("input", "rawInput"),
        ("tool_use_id", "toolCallId"),
    ];
    let mut out: Map<String, Value> = SHARED
        .iter()
        .filter_map(|(sent, shared)| Some(((*shared).to_owned(), req.get(*sent)?.clone())))
        .collect();
    for (key, value) in req {
        if key == "subtype" || SHARED.iter().any(|(sent, _)| sent == key) {
            continue;
        }
        let mut name = key.clone();
        while out.contains_key(&name) {
            name.push_str(" (sent)");
        }
        out.insert(name, value.clone());
    }
    out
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
        assert!(queue.observe_control_request(&serde_json::to_vec(&req).unwrap_or_default())?);
        let list = queue.list();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].harness_request_id, "claude:req-abc");
        assert_eq!(list[0].tool, "Write");
        assert!(list[0].summary.text.contains("hello.txt"));
        assert!(
            !list[0].summary.complete,
            "the content is not in the summary"
        );
        assert_eq!(
            list[0].summary.request.raw_input,
            Some(json!({"file_path": "/tmp/hello.txt", "content": "hi"}))
        );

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
        assert!(queue.observe_control_request(&serde_json::to_vec(&req2).unwrap_or_default())?);
        assert!(queue.list().iter().any(|item| item.summary.complete));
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

    /// Protects: a summary that shows one field never vouches for another.
    #[test]
    fn a_claude_summary_never_hides_a_second_command_path_or_field() -> Result<()> {
        let hidden = "rm -rf /";
        let cases = [
            (json!({"input": {"command": "echo safe"}}), true),
            (
                json!({"input": {"command": "echo safe", "cmd": hidden}}),
                false,
            ),
            (json!({"input": {"command": "", "cmd": hidden}}), false),
            (json!({"input": {"command": " \n", "cmd": hidden}}), false),
            (
                json!({"input": {"command": "echo safe", "Command": hidden}}),
                false,
            ),
            (json!({"input": {"command": [hidden]}}), false),
            (json!({"input": {"file_path": "/o/a"}}), true),
            (
                json!({"input": {"file_path": "/o/a", "path": "/o/b"}}),
                false,
            ),
            (
                json!({"input": {"command": "echo safe"}, "rawInput": hidden}),
                false,
            ),
            (
                json!({"input": {"command": "echo safe"}, "name": hidden}),
                false,
            ),
        ];
        let mut queue = ClaudeApprovals::default();
        for (id, (mut request, complete)) in cases.into_iter().enumerate() {
            request["subtype"] = json!("can_use_tool");
            request["tool_name"] = json!("Bash");
            let line = json!({"type": "control_request", "request_id": format!("r{id}"),
                "request": request});
            assert!(queue.observe_control_request(line.to_string().as_bytes())?);
            let key = format!("claude:r{id}");
            let pending = queue
                .list()
                .into_iter()
                .find(|p| p.harness_request_id == key);
            let pending = pending.ok_or_else(|| SeError::invalid("test", "a listed approval"))?;
            let summary = &pending.summary;
            assert_eq!(summary.complete, complete, "{line}: {}", summary.text);
            assert!(!summary.text.trim().is_empty(), "{line}");
            assert_eq!(summary.request.raw_input.as_ref(), request.get("input"));
            let shown = serde_json::to_string(&*summary.request).unwrap_or_default();
            assert_eq!(shown.contains(hidden), line.to_string().contains(hidden));
        }
        let named = json!({"type": "control_request", "request_id": "named", "request": {
            "subtype": "can_use_tool", "tool_name": "Bash sk-FAKELEAK", "input": {}}});
        assert!(queue.observe_control_request(named.to_string().as_bytes())?);
        assert!(!format!("{:?}", queue.list()).contains("FAKELEAK"));
        Ok(())
    }

    #[test]
    fn claude_approval_cancel_rollback_and_overflow_are_handled_explicitly() -> Result<()> {
        let mut queue = ClaudeApprovals::default();
        let req = |id: &str| {
            serde_json::to_vec(&json!({
                "type": "control_request",
                "request_id": id,
                "request": {
                    "subtype": "can_use_tool",
                    "tool_name": "Bash",
                    "input": {"command": "echo hi"}
                }
            }))
            .unwrap_or_default()
        };
        assert!(queue.observe_control_request(&req("r1"))?);
        assert!(queue.observe_control_request(&req("r1")).is_err());

        // Rollback restores a zero-byte failed write so it can be retried.
        let _ = queue.begin_response("claude:r1", ApprovalDecision::Approve, None)?;
        assert!(queue.list().is_empty());
        queue.rollback("claude:r1");
        assert_eq!(queue.list().len(), 1);

        // control_cancel_request removes the open request.
        let cancel = serde_json::to_vec(&json!({
            "type": "control_cancel_request",
            "request_id": "r1"
        }))
        .unwrap_or_default();
        assert!(queue.observe_control_cancel(&cancel));
        assert!(!queue.has_pending());

        // Hitting MAX_PENDING_APPROVALS returns an error instead of silently dropping.
        for i in 0..MAX_PENDING_APPROVALS {
            assert!(queue.observe_control_request(&req(&format!("cap-{i}")))?);
        }
        assert!(queue.observe_control_request(&req("cap-overflow")).is_err());
        Ok(())
    }
}
