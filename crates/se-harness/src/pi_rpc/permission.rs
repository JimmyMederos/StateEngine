//! Permission parsing and ACP-compatible policy evaluation for Pi RPC tool
//! calls forwarded through `pi-guard.mjs`.
use crate::{
    acp::{PermissionOption, PermissionView},
    harness::binding::PendingApproval,
    tool_capture::summary,
};
use serde_json::{Value, json};

pub(super) fn pi_tool_kind(tool_name: &str) -> &'static str {
    match tool_name {
        "read" => "read",
        "grep" | "find" | "ls" => "search",
        "edit" | "write" => "edit",
        "bash" | "powershell" => "execute",
        _ => "other",
    }
}

pub(super) struct PiPermission {
    pub ui_id: String,
    pub tool: Value,
    pub prioritized_targets: Vec<String>,
    pub view: PermissionView,
    pub policy_reason: Option<&'static str>,
    pub requested_at_us: i64,
}

impl PiPermission {
    pub fn from_guard_message(request_num: u64, ui_id: String, message: &str) -> Self {
        let parsed = serde_json::from_str::<Value>(message).ok();
        let tool_name = parsed
            .as_ref()
            .and_then(|v| v.get("toolName"))
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty() && v.len() <= 256)
            .unwrap_or("unknown");
        let unverified = parsed.as_ref().is_some_and(|v| {
            v.get("oversized").and_then(Value::as_bool) == Some(true)
                || v.get("unserializable").and_then(Value::as_bool) == Some(true)
        });
        let raw_input = if unverified {
            Value::Null
        } else {
            parsed
                .as_ref()
                .and_then(|v| v.get("input"))
                .cloned()
                .unwrap_or(Value::Null)
        };
        let mut tool =
            json!({"title": tool_name, "kind": pi_tool_kind(tool_name), "rawInput": raw_input});
        if let Some(id) = parsed
            .as_ref()
            .and_then(|v| v.get("toolCallId"))
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty() && v.len() <= 512)
        {
            tool["toolCallId"] = Value::String(id.to_owned());
        }
        let requested_at_us = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_micros()).ok())
            .unwrap_or(0);
        let options = vec![
            PermissionOption {
                id: "allow_once".into(),
                name: "Allow once".into(),
                kind: "allow_once".into(),
            },
            PermissionOption {
                id: "reject_once".into(),
                name: "Reject once".into(),
                kind: "reject_once".into(),
            },
        ];
        Self {
            ui_id,
            view: PermissionView {
                request: request_num,
                tool: tool.clone(),
                options,
                response_uncertain: false,
            },
            tool,
            prioritized_targets: Vec::new(),
            policy_reason: None,
            requested_at_us,
        }
    }

    pub fn to_pending(&self) -> PendingApproval {
        let raw = summary::describe_tool_call_prioritized(&self.tool, &self.prioritized_targets)
            .unwrap_or_else(|| {
                summary::sanitize_refusal_detail(
                    self.tool
                        .get("title")
                        .and_then(Value::as_str)
                        .unwrap_or("tool call"),
                )
            });
        let line = se_types::terminal::line(&raw);
        PendingApproval {
            harness_request_id: self.view.request.to_string(),
            tool: summary::tool_label(&self.tool),
            summary: crate::tool_capture::redact::cap_utf8(
                &line,
                crate::tool_capture::redact::MAX_DETAIL_BYTES,
            ),
            requested_at_us: self.requested_at_us,
        }
    }

    pub fn describe_refusal(&self, reason: &str) -> String {
        match summary::describe_refused_tool_prioritized(&self.tool, &self.prioritized_targets) {
            Some(detail) => format!("{reason} {detail}"),
            None => reason.to_owned(),
        }
    }

    pub fn describe_approval(&self, reason: Option<&str>) -> String {
        let base =
            summary::describe_approved_tool_prioritized(&self.tool, &self.prioritized_targets);
        match reason.map(str::trim).filter(|s| !s.is_empty()) {
            Some(note) => format!("{base} ({})", crate::acp::sanitize_summary(note)),
            None => base,
        }
    }
}
