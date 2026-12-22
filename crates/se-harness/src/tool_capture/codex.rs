//! Canonical tool completions only; raw response items and deltas are duplicates.
use super::*;
use se_types::ProviderSessionId;
use serde_json::Value;

pub fn decode(bytes: &[u8], conversation: &ProviderSessionId) -> Result<Option<Fact>> {
    let value: Value = serde_json::from_slice(bytes).map_err(json_error)?;
    if value.get("type").and_then(Value::as_str) != Some("event_msg")
        || value.pointer("/payload/type").and_then(Value::as_str) != Some("item_completed")
    {
        return Ok(None);
    }
    let payload = &value["payload"];
    if payload.get("thread_id").and_then(Value::as_str) != Some(conversation.as_str()) {
        return Err(SeError::invalid(
            "native tool thread",
            "the bound Codex conversation",
        ));
    }
    Ok(
        item(&payload["item"], payload.get("turn_id"))?.map(|fact| Fact {
            completed_unix_ms: recorded_at(&value),
            ..fact
        }),
    )
}
pub fn notification(value: &Value, conversation: &ProviderSessionId) -> Result<Option<Fact>> {
    if value.get("method").and_then(Value::as_str) != Some("item/completed") {
        return Ok(None);
    }
    let params = &value["params"];
    if params.get("threadId").and_then(Value::as_str) != Some(conversation.as_str()) {
        return Err(SeError::invalid(
            "native tool thread",
            "the bound Codex conversation",
        ));
    }
    item(&params["item"], params.get("turnId"))
}
/// A provider mask can cover a span the local credential filter did not
/// recognize. Reconcile only when every visible span matches in order, so a
/// provider-only mask never wedges acknowledgement while conflicting visible
/// commands still refuse.
pub(super) fn reconcile_command(expected: &mut Target, recorded: &Target) {
    let (Target::Command(a), Target::Command(b)) = (&*expected, recorded) else {
        return;
    };
    const MASK: &str = "[REDACTED_SECRET]";
    if !a.contains(MASK) && !b.contains(MASK) {
        return;
    }
    if a.replace(MASK, "[redacted]") == b.replace(MASK, "[redacted]")
        || (a.contains(MASK) && visible_spans_match(a, b, MASK))
        || (b.contains(MASK) && visible_spans_match(b, a, MASK))
    {
        *expected = recorded.clone();
    }
}

fn visible_spans_match(masked: &str, other: &str, mask: &str) -> bool {
    let mut parts = masked.split(mask);
    let Some(first) = parts.next() else {
        return false;
    };
    let Some(mut rest) = other.strip_prefix(first) else {
        return false;
    };
    let tail: Vec<&str> = parts.collect();
    if let Some((last, middle)) = tail.split_last() {
        for part in middle {
            let Some((_, after)) = rest.split_once(part) else {
                return false;
            };
            rest = after;
        }
        rest.ends_with(last)
    } else {
        rest.is_empty()
    }
}

fn item(value: &Value, turn: Option<&Value>) -> Result<Option<Fact>> {
    let kind = value.get("type").and_then(Value::as_str);
    if !matches!(
        kind,
        Some(
            "FileChange"
                | "fileChange"
                | "McpToolCall"
                | "mcpToolCall"
                | "CommandExecution"
                | "commandExecution"
        )
    ) {
        return Ok(None);
    }
    let turn_id = label(turn, 256);
    let item_id = label(value.get("id"), 256);
    let call_id = label(value.get("call_id").or_else(|| value.get("callId")), 256);
    let native = if item_id.is_some() || call_id.is_some() {
        NativeIdentity::CodexItem {
            turn_id,
            item_id,
            call_id,
        }
    } else {
        NativeIdentity::Unknown(UnknownReason::NoNativeIdentity)
    };
    // Keep the namespaces in the durable key, even when a field is over budget.
    let key = serde_json::to_string(&(
        turn,
        value.get("id"),
        value.get("call_id").or_else(|| value.get("callId")),
    ))
    .map_err(json_error)?;
    let key = if matches!(native, NativeIdentity::Unknown(_)) {
        format!(
            "{key}/{}",
            se_types::hex_lower(&Sha256::digest(
                serde_json::to_vec(value).map_err(json_error)?
            ))
        )
    } else {
        key
    };
    let mut outcome = match value.get("status").and_then(Value::as_str) {
        Some("completed" | "Completed") if value.get("error").is_some_and(|e| !e.is_null()) => {
            Outcome::Unknown(UnknownReason::ConflictingEvidence)
        }
        Some("completed" | "Completed") => Outcome::Succeeded,
        Some("failed" | "Failed") => Outcome::Failed,
        Some("declined" | "Declined" | "cancelled" | "Cancelled") => Outcome::Cancelled,
        Some("inProgress" | "InProgress") => Outcome::Unknown(UnknownReason::Pending),
        _ => Outcome::Unknown(UnknownReason::NoNativeOutcome),
    };
    let (tool, target) = if matches!(kind, Some("CommandExecution" | "commandExecution")) {
        if matches!(outcome, Outcome::Succeeded)
            && value
                .get("exit_code")
                .or_else(|| value.get("exitCode"))
                .and_then(Value::as_i64)
                .is_some_and(|code| code != 0)
        {
            outcome = Outcome::Failed;
        }
        (
            ToolName::Known("CommandExecution".into()),
            super::targets::command(value.get("command")),
        )
    } else if matches!(kind, Some("FileChange" | "fileChange")) {
        (ToolName::Known("FileChange".into()), changed_paths(value))
    } else {
        (
            tool(value.get("tool")),
            super::targets::arguments(value.get("arguments"), value.get("cwd")),
        )
    };
    Ok(Some(Fact {
        key,
        native,
        phase: Phase::Completed,
        tool,
        target,
        outcome,
        // The live notification carries no record time; the rollout line does.
        completed_unix_ms: None,
    }))
}
fn changed_paths(value: &Value) -> Target {
    let mut paths = Vec::new();
    match value.get("changes") {
        Some(Value::Array(changes)) if changes.len() <= 16 => {
            for change in changes {
                let Some(path) = change.get("path") else {
                    return Target::Unknown(UnknownReason::UnsupportedShape);
                };
                paths.push(path.clone());
                if let Some(moved) = change.pointer("/kind/move_path").filter(|v| !v.is_null()) {
                    paths.push(moved.clone());
                }
            }
        }
        // Native rollout FileChange uses path-keyed PatchChange values; RPC
        // fileChange instead carries an array of FileUpdateChange objects.
        Some(Value::Object(changes)) if changes.len() <= 16 => {
            for (path, change) in changes {
                if !matches!(
                    change.get("type").and_then(Value::as_str),
                    Some("add" | "delete" | "update")
                ) {
                    return Target::Unknown(UnknownReason::UnsupportedShape);
                }
                paths.push(Value::String(path.clone()));
                if let Some(moved) = change.get("move_path").filter(|v| !v.is_null()) {
                    paths.push(moved.clone());
                }
            }
        }
        Some(Value::Array(_)) | Some(Value::Object(_)) => {
            return Target::Unknown(UnknownReason::OverBudget);
        }
        _ => return Target::Unknown(UnknownReason::UnsupportedShape),
    }
    let mut target = super::targets::paths(paths.iter().collect(), value.get("cwd"));
    if let Target::Paths(paths) = &mut target {
        // A path-keyed object has no array order. Compare the complete native
        // path set in a stable order across both representations.
        paths.sort_by(|a, b| a.spelling.cmp(&b.spelling));
    }
    target
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notification_preserves_redacted_command() -> Result<()> {
        let conversation: ProviderSessionId = "test-thread".parse()?;
        let command = "deploy --token [REDACTED_SECRET] --password synthetic-password";
        let value = serde_json::json!({
            "method": "item/completed",
            "params": {
                "threadId": conversation.as_str(),
                "turnId": "turn",
                "item": {
                    "type": "commandExecution",
                    "id": "command",
                    "command": command,
                    "status": "completed"
                }
            }
        });
        assert!(matches!(
            notification(&value, &conversation)?,
            Some(Fact { target: Target::Command(text), .. })
                if text == "deploy --token [REDACTED_SECRET] --password [redacted]"
        ));
        Ok(())
    }
}
