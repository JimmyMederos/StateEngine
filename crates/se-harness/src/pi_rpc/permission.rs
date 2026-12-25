//! Permission parsing, Pi-specific path normalization (`@` prefix, Unicode
//! spaces, `file://` URLs, Windows shell drive paths), and ACP-compatible
//! policy evaluation for tool calls forwarded through `pi-guard.mjs`.
use crate::{
    acp::{
        PermissionPolicy, PermissionView, WorkspaceCheck,
        client::{Client, WorkspaceOutcome},
    },
    harness::binding::PendingApproval,
    tool_capture::{
        approval_request::{ApprovalSummary, Asked},
        summary, workspace_targets,
    },
};
use se_core::ops::{ApprovalOption, ApprovalOptionKind};
use serde_json::{Map, Value, json};

const PATH_ARRAY_KEYS_NORM: [&str; 4] = ["files", "paths", "locations", "targets"];

pub(super) fn pi_tool_kind(tool_name: &str) -> &'static str {
    match tool_name {
        "read" => "read",
        "grep" | "find" | "ls" => "search",
        "edit" | "write" => "edit",
        "bash" | "powershell" => "execute",
        _ => "other",
    }
}

fn is_unicode_space(ch: char) -> bool {
    matches!(
        ch,
        '\u{00A0}' | '\u{2000}'..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}'
    )
}

#[cfg(windows)]
fn normalize_windows_shell_path(path: &str) -> String {
    if !path.starts_with('/') || path.starts_with("//") || path.contains('\\') {
        return path.to_owned();
    }
    let rest = path
        .strip_prefix("/mnt/")
        .or_else(|| path.strip_prefix("/cygdrive/"))
        .unwrap_or(&path[1..]);
    let mut chars = rest.chars();
    let Some(drive) = chars.next().filter(|c| c.is_ascii_alphabetic()) else {
        return path.to_owned();
    };
    let tail = chars.as_str();
    if tail.is_empty() {
        format!("{}:\\", drive.to_ascii_uppercase())
    } else if let Some(after) = tail.strip_prefix('/') {
        format!(
            "{}:\\{}",
            drive.to_ascii_uppercase(),
            after.replace('/', "\\")
        )
    } else {
        path.to_owned()
    }
}

#[cfg(not(windows))]
fn normalize_windows_shell_path(path: &str) -> String {
    path.to_owned()
}

/// Mirrors Pi's `normalizePath` in `dist/utils/paths.js`: replaces Unicode
/// spaces, strips a single leading `@`, converts Git Bash / WSL drive paths on
/// Windows, and flags `file://` URLs as unverifiable so containment fails closed.
pub(super) fn normalize_pi_path(raw: &str) -> (String, bool) {
    let mut out = if raw.chars().any(is_unicode_space) {
        raw.chars()
            .map(|c| if is_unicode_space(c) { ' ' } else { c })
            .collect()
    } else {
        raw.to_owned()
    };
    if let Some(stripped) = out.strip_prefix('@') {
        out = stripped.to_owned();
    }
    out = normalize_windows_shell_path(&out);
    let is_file_url = out
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("file://"));
    (out, is_file_url)
}

/// The form of `raw` that a tool which does not strip Pi's `@` could open.
/// Windows allows no `:` in a name, so `@C:\file` opens nothing there and only
/// the path behind the `@` is reachable. A `..` could cancel the `@C:` part, and
/// any other `@name` is a real name that may be a link, so both stay as sent.
fn openable_path(raw: &str, windows: bool) -> &str {
    let Some(rest) = raw.strip_prefix('@').filter(|_| windows) else {
        return raw;
    };
    let on_a_drive = matches!(
        rest.as_bytes(),
        [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic()
    );
    if on_a_drive && !rest.contains("..") {
        rest
    } else {
        raw
    }
}

/// Rebuilds a tool payload with `map` applied to every path the workspace
/// check inspects.
fn map_paths(value: &Value, in_path_list: bool, map: &mut dyn FnMut(&str) -> String) -> Value {
    match value {
        Value::String(path) if in_path_list => Value::String(map(path)),
        Value::Array(items) => items
            .iter()
            .map(|item| map_paths(item, in_path_list, map))
            .collect(),
        Value::Object(fields) => {
            let mut out = Map::with_capacity(fields.len());
            for (key, field) in fields {
                let next = if workspace_targets::is_path_key(key)
                    || workspace_targets::matches_any_norm(key, &PATH_ARRAY_KEYS_NORM)
                {
                    map_paths(field, true, map)
                } else if workspace_targets::matches_any_norm(key, &["arguments", "rawinput"]) {
                    map_paths(field, false, map)
                } else {
                    field.clone()
                };
                out.insert(key.clone(), next);
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

pub(super) struct PiPermission {
    pub ui_id: String,
    pub tool: Value,
    pub targets_truncated: bool,
    pub prioritized_targets: Vec<String>,
    pub view: PermissionView,
    policy_reason: Option<&'static str>,
    pub requested_at_us: i64,
    /// Pointer to the input or name the guard's message lacks.
    unsent: Option<&'static str>,
    /// What the Owner sees, built once when the request parks.
    owner_view: Option<ApprovalSummary>,
}

impl PiPermission {
    pub fn from_guard_message(request_num: u64, ui_id: String, message: &str) -> Self {
        let parsed = serde_json::from_str::<Value>(message).ok();
        let named = parsed
            .as_ref()
            .and_then(|v| v.get("toolName"))
            .and_then(Value::as_str)
            .filter(|v| !v.trim().is_empty() && v.len() <= 256);
        let tool_name = named.unwrap_or("unknown");
        let unverified = parsed.as_ref().is_none_or(|v| {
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
        // An explicit `{}` is the whole input of a tool that takes none.
        let unsent = if !raw_input.is_object() {
            Some("/raw_input")
        } else if named.is_none() {
            Some("/name")
        } else {
            None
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
            ApprovalOption {
                id: "allow_once".into(),
                name: "Allow once".into(),
                kind: ApprovalOptionKind::AllowOnce,
            },
            ApprovalOption {
                id: "reject_once".into(),
                name: "Reject once".into(),
                kind: ApprovalOptionKind::RejectOnce,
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
            targets_truncated: false,
            prioritized_targets: Vec::new(),
            policy_reason: None,
            requested_at_us,
            unsent,
            owner_view: None,
        }
    }

    /// Evaluates workspace containment against both the paths as sent (see
    /// [`openable_path`]) and Pi's normalized form (`@` stripping, Unicode
    /// spaces, `file://`, Windows shell drive paths). An extension may replace a
    /// built-in tool and open the path as sent, so both must verify inside the
    /// workspace for automatic approval under `default`.
    pub async fn check_workspace(
        &self,
        client: &Client,
        policy: PermissionPolicy,
    ) -> WorkspaceOutcome {
        let mut unverifiable = Vec::new();
        let mut changed = false;
        let normalized = map_paths(&self.tool, false, &mut |path| {
            let (norm, is_url) = normalize_pi_path(path);
            changed |= norm != path;
            if is_url {
                unverifiable.push(norm.clone());
            }
            norm
        });
        if !unverifiable.is_empty() {
            let truncated =
                crate::tool_capture::workspace_targets::inspect_target_paths(&self.tool).truncated
                    || (changed
                        && crate::tool_capture::workspace_targets::inspect_target_paths(
                            &normalized,
                        )
                        .truncated);
            return WorkspaceOutcome {
                check: WorkspaceCheck::OutsideOrUnverified,
                outside_targets: if truncated { Vec::new() } else { unverifiable },
                truncated,
            };
        }
        let as_sent = map_paths(&self.tool, false, &mut |path| {
            openable_path(path, cfg!(windows)).to_owned()
        });
        let raw = client.check_tool_workspace(policy, &as_sent).await;
        if !changed {
            return raw;
        }
        let norm = client.check_tool_workspace(policy, &normalized).await;
        let check = match (raw.check, norm.check) {
            (WorkspaceCheck::NotRequired, WorkspaceCheck::NotRequired) => {
                WorkspaceCheck::NotRequired
            }
            (WorkspaceCheck::Contained, WorkspaceCheck::Contained)
            | (WorkspaceCheck::Contained, WorkspaceCheck::NotRequired)
            | (WorkspaceCheck::NotRequired, WorkspaceCheck::Contained) => WorkspaceCheck::Contained,
            (WorkspaceCheck::OutsideOrUnverified, _) | (_, WorkspaceCheck::OutsideOrUnverified) => {
                WorkspaceCheck::OutsideOrUnverified
            }
        };
        let outside_targets = if !norm.outside_targets.is_empty() {
            norm.outside_targets
        } else {
            raw.outside_targets
        };
        WorkspaceOutcome {
            check,
            outside_targets,
            truncated: raw.truncated || norm.truncated,
        }
    }

    /// Hold this request for the Owner because of `reason`.
    pub fn park(&mut self, reason: &'static str) {
        self.policy_reason = Some(reason);
        self.owner_view = Some(self.present());
    }

    fn present(&self) -> ApprovalSummary {
        Asked {
            tool: &self.tool,
            policy_reason: self.policy_reason,
            prioritized: &self.prioritized_targets,
            flagged: &self.prioritized_targets,
            unsent: self.unsent,
            call: Default::default(),
        }
        .describe(&self.tool)
    }

    pub fn to_pending(&self) -> PendingApproval {
        PendingApproval {
            harness_request_id: self.view.request.to_string(),
            tool: summary::tool_label(&self.tool),
            summary: self.owner_view.clone().unwrap_or_else(|| self.present()),
            grant: se_core::ops::ApprovalGrant::ONE_CALL,
            requested_at_us: self.requested_at_us,
        }
    }

    pub fn describe_refusal(&self, reason: &str) -> String {
        let text =
            match summary::describe_refused_tool_prioritized(&self.tool, &self.prioritized_targets)
            {
                Some(detail) => format!("{reason} {detail}"),
                None => reason.to_owned(),
            };
        crate::tool_capture::redact::cap_utf8(&text, MAX_AUDIT_ENTRY_BYTES)
    }

    pub fn describe_approval(&self, reason: Option<&str>) -> String {
        let base =
            summary::describe_approved_tool_prioritized(&self.tool, &self.prioritized_targets);
        let text = match reason.map(str::trim).filter(|s| !s.is_empty()) {
            Some(note) => format!("{base} ({})", crate::acp::sanitize_summary(note)),
            None => base,
        };
        crate::tool_capture::redact::cap_utf8(&text, MAX_AUDIT_ENTRY_BYTES)
    }
}

pub(super) enum PiMcpKind {
    OwnedStateEngine,
    DecoyStateEngine,
    Other,
}

fn is_bare_se_tool(rest: &str) -> bool {
    rest.len() > "stateengine_".len()
        && rest.starts_with("stateengine_")
        && rest
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

impl PiPermission {
    /// Classifies MCP tools against this launch's unique `se_<hex>` server
    /// name so a user-configured `"stateengine"` server in `~/.pi/agent/mcp.json`
    /// cannot match `acp::permission`'s legacy static prefix, while genuine
    /// external MCP servers (e.g. `mcp__github__*`) follow the saved preset.
    pub(super) fn classify_mcp(&self, expected_server: &str) -> PiMcpKind {
        let title = self
            .tool
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let owned_prefix = format!("mcp__{expected_server}__");
        if let Some(rest) = title.strip_prefix(&owned_prefix) {
            return if is_bare_se_tool(rest) {
                PiMcpKind::OwnedStateEngine
            } else {
                PiMcpKind::DecoyStateEngine
            };
        }
        let is_legacy_se = title.starts_with("mcp__stateengine__")
            || title.starts_with("mcp_stateengine_")
            || title.starts_with("stateengine/")
            || title.starts_with("stateengine:")
            || title.starts_with("stateengine.")
            || is_bare_se_tool(title)
            || title.eq_ignore_ascii_case("call_mcp_tool");
        if is_legacy_se {
            return PiMcpKind::DecoyStateEngine;
        }
        PiMcpKind::Other
    }
}

pub(super) const MAX_AUDIT_ENTRY_BYTES: usize = 2048;

pub(super) enum PermissionDelivery {
    Pending(super::turn::AuditSlot),
    Delivering {
        confirmed: bool,
        detail: String,
        slot: super::turn::AuditSlot,
    },
    Uncertain,
}

pub(super) struct PendingPermission {
    pub perm: PiPermission,
    pub delivery: PermissionDelivery,
}

impl PendingPermission {
    pub fn view(&self) -> PermissionView {
        let mut view = self.perm.view.clone();
        view.response_uncertain = matches!(self.delivery, PermissionDelivery::Uncertain);
        view
    }
}

#[cfg(test)]
mod tests {
    use super::openable_path;

    #[test]
    fn only_an_at_sign_before_a_windows_drive_path_is_dropped() {
        for path in [r"@C:\ws\a.txt", "@c:/ws/a.txt", r"@D:\outside\a.txt"] {
            assert_eq!(openable_path(path, true), &path[1..]);
            assert_eq!(openable_path(path, false), path);
        }
        for kept in [
            r"C:\ws\a.txt",
            r"@C:\..\..\outside.txt",
            r"@..\outside.txt",
            "@C:a.txt",
            "@@C:/ws/a.txt",
            "@notes/a.txt",
            "@/ws/a.txt",
            r"@\\server\share\a.txt",
            "@file:///C:/outside.txt",
            "@\u{e9}:/a.txt",
            "@",
        ] {
            assert_eq!(openable_path(kept, true), kept);
        }
    }
}
