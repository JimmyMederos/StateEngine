//! Text records from the pinned Claude JSONL source. The stable record uuid is
//! the item identity; requestId can span several records and is not a turn key.
use se_core::ops::continuity::recorded_for;
use se_types::{Body, ProviderSessionId, Result, SeError};
use serde_json::Value;
pub struct TextRecord {
    pub vendor_turn: String,
    pub role: se_store::Role,
    pub text: Body,
}
pub fn decode(bytes: &[u8], conversation: &ProviderSessionId) -> Result<Option<TextRecord>> {
    if bytes
        .iter()
        .all(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
    {
        return Ok(None);
    }
    let value: Value =
        serde_json::from_slice(bytes).map_err(|_| invalid("a complete JSON record"))?;
    let object = value.as_object().ok_or_else(|| invalid("a JSON object"))?;
    let kind = object
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("an explicit string record type"))?;
    if kind == "attachment"
        && let Some(typed) = typed_mid_turn(object, conversation)?
    {
        return Ok(Some(typed));
    }
    if kind != "user" && kind != "assistant" {
        return decode_metadata_record(object, kind, conversation);
    }
    if object.get("sessionId").and_then(Value::as_str) != Some(conversation.as_str()) {
        return Err(invalid("the actual bound conversation on a text record"));
    }
    if object.get("isSidechain").and_then(Value::as_bool) == Some(true) {
        return Ok(None);
    }
    let vendor_turn = vendor_uuid(object)?;
    let message = object
        .get("message")
        .and_then(Value::as_object)
        .ok_or_else(|| invalid("a provider message object"))?;
    if message.get("role").and_then(Value::as_str) != Some(kind) {
        return Err(invalid("matching record and message roles"));
    }
    if kind == "assistant" && message.get("model").and_then(Value::as_str) == Some("<synthetic>") {
        return Ok(None);
    }
    let content = message
        .get("content")
        .ok_or_else(|| invalid("a provider content field"))?;
    let text = extract_content_text(content, kind)?;
    if text.is_empty() {
        return Ok(None);
    }
    Ok(Some(TextRecord {
        vendor_turn: vendor_turn.into(),
        role: if kind == "user" {
            se_store::Role::User
        } else {
            se_store::Role::Assistant
        },
        text: Body::new(text)?,
    }))
}

/// What the person typed while the agent worked. Claude hands it to the model
/// in an attachment and writes no user record of it. Messages of other agents,
/// notices and attachments of any other shape stay bookkeeping; a person's own
/// that cannot be read is refused like any other turn of theirs.
fn typed_mid_turn(
    object: &serde_json::Map<String, Value>,
    conversation: &ProviderSessionId,
) -> Result<Option<TextRecord>> {
    let Some(held) = object.get("attachment") else {
        return Ok(None);
    };
    let says = |key: &str, value: &str| held.get(key).and_then(Value::as_str) == Some(value);
    let person = held.pointer("/origin/kind").and_then(Value::as_str) == Some("human");
    if !says("type", "queued_command") || !says("commandMode", "prompt") || !person {
        return Ok(None);
    }
    if object.get("sessionId").and_then(Value::as_str) != Some(conversation.as_str()) {
        return Err(invalid(
            "the actual bound conversation on a prompt a person queued",
        ));
    }
    if object.get("isSidechain").and_then(Value::as_bool) == Some(true) {
        return Ok(None);
    }
    let vendor_turn = vendor_uuid(object)?;
    let prompt = held
        .get("prompt")
        .ok_or_else(|| invalid("the prompt a person queued"))?;
    let text = extract_content_text(prompt, "user")?;
    if text.is_empty() {
        return Ok(None);
    }
    Ok(Some(TextRecord {
        vendor_turn: vendor_turn.into(),
        role: se_store::Role::User,
        text: Body::new(text)?,
    }))
}

fn vendor_uuid(object: &serde_json::Map<String, Value>) -> Result<&str> {
    let uuid = object
        .get("uuid")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("a stable vendor record uuid"))?;
    if uuid.is_empty() || uuid.len() > 512 || uuid.contains('\0') {
        return Err(invalid("a bounded nonempty vendor record uuid"));
    }
    Ok(uuid)
}

fn decode_metadata_record(
    object: &serde_json::Map<String, Value>,
    kind: &str,
    conversation: &ProviderSessionId,
) -> Result<Option<TextRecord>> {
    if object.contains_key("sessionId")
        && object.get("sessionId").and_then(Value::as_str) != Some(conversation.as_str())
    {
        return Err(invalid(
            "the bound conversation when metadata names a session",
        ));
    }
    if noise_kind(kind)
        && !matches!(kind, "api-request-blob" | "queue-operation")
        && (object.contains_key("message") || object.contains_key("content"))
    {
        return Err(invalid("bookkeeping without message or content fields"));
    }
    if !known_metadata(kind)
        && matches!(
            object
                .get("message")
                .and_then(|m| m.get("role"))
                .and_then(Value::as_str),
            Some("user" | "assistant")
        )
    {
        return Err(invalid(
            "a recognized text record type; an unknown message-bearing record may be a real turn",
        ));
    }
    let mut notice =
        se_core::ops::transcript::Record::new(kind, object.get("subtype").and_then(Value::as_str));
    if kind == "queue-operation"
        && object.get("operation").and_then(Value::as_str) == Some("enqueue")
        && object.contains_key("content")
    {
        let text = object
            .get("content")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("the actual queued input text"))?;
        if text.is_empty() {
            return Err(invalid("nonempty queued input text"));
        }
        Body::new(text)?;
        notice.subtype = Some("enqueue".into());
        notice.queued_input = Some(se_core::ops::queued_input::QueuedInput {
            enqueue: Some(notice.position.clone()),
            outcome: se_core::ops::queued_input::Outcome::Unresolved,
            reason: None,
            delivery: se_core::ops::queued_input::Delivery::Unresolved,
            outcome_position: None,
            text: Some(recorded_for(se_store::Role::User, text).into_owned()),
        });
    }
    Ok(Some(TextRecord {
        vendor_turn: String::new(),
        role: se_store::Role::System,
        text: notice.body()?,
    }))
}

fn extract_content_text(content: &Value, kind: &str) -> Result<String> {
    let mut text = String::new();
    match content {
        Value::String(value) => append(&mut text, value)?,
        Value::Array(blocks) => {
            for block in blocks {
                match block.get("type").and_then(Value::as_str) {
                    Some("text") => append(
                        &mut text,
                        block
                            .get("text")
                            .and_then(Value::as_str)
                            .ok_or_else(|| invalid("a text block string"))?,
                    )?,
                    Some("tool_result") if kind == "user" => {
                        // Tool replies stay in the pinned source evidence;
                        // the public chat family contains user/assistant turns.
                        tool_result(block.get("content"))?;
                    }
                    // These known blocks carry no visible chat prose. They remain
                    // in the source evidence digest; no text prefix is truncated.
                    Some("thinking" | "redacted_thinking" | "tool_use" | "fallback")
                        if kind == "assistant" => {}
                    Some("image" | "document") if kind == "user" => (),
                    _ => return Err(unknown_block("content", block)),
                }
            }
        }
        _ => return Err(invalid("string or block-array content")),
    }
    Ok(text)
}
fn tool_result(content: Option<&Value>) -> Result<()> {
    match content {
        // A result with nothing to say carries no content at all.
        None | Some(Value::String(_)) => Ok(()),
        Some(Value::Array(parts)) => {
            for part in parts {
                match part.get("type").and_then(Value::as_str) {
                    Some("text") if part.get("text").and_then(Value::as_str).is_some() => (),
                    // Tool search returns references to discovered tools. These
                    // remain source evidence, just like tool text; neither is
                    // a human message or public conversation prose.
                    Some("tool_reference")
                        if part
                            .get("tool_name")
                            .and_then(Value::as_str)
                            .is_some_and(|name| {
                                !name.is_empty()
                                    && name.len() <= 512
                                    && !name.chars().any(char::is_control)
                            }) => {}
                    // What a tool showed, such as a screenshot: evidence, not prose.
                    Some("image" | "document")
                        if part.get("source").is_some_and(Value::is_object) => {}
                    Some("search_result") if part.get("source").is_some_and(Value::is_string) => {}
                    Some("text" | "tool_reference") => {
                        return Err(invalid(
                            "a tool-result text string or bounded tool reference name",
                        ));
                    }
                    _ => return Err(unknown_block("tool-result", part)),
                }
            }
            Ok(())
        }
        _ => Err(invalid("supported tool-result content")),
    }
}
fn unknown_block(context: &str, block: &Value) -> SeError {
    let Some(kind) = block.get("type").and_then(Value::as_str) else {
        return invalid("an explicit content block type");
    };
    let name: String = kind.chars().take(128).collect();
    let truncated = if name.len() < kind.len() {
        " (truncated)"
    } else {
        ""
    };
    SeError::invalid(
        &format!("pinned Claude transcript {context} block type {name:?}{truncated}"),
        "a supported content block; preserve the old cursor on schema drift",
    )
}
fn append(target: &mut String, value: &str) -> Result<()> {
    let length = target
        .len()
        .checked_add(value.len())
        .ok_or_else(|| invalid("a bounded body"))?;
    if length > Body::MAX_BYTES {
        return Err(SeError::too_large("capture body", Body::MAX_BYTES, length));
    }
    if value.contains('\0') {
        return Err(invalid("text without NUL"));
    }
    target.push_str(value);
    Ok(())
}
fn invalid(expected: &str) -> SeError {
    SeError::invalid("pinned Claude transcript", expected)
}

/// Frequent provider bookkeeping, summarized with the next captured record.
pub fn noise_kind(kind: &str) -> bool {
    matches!(
        kind,
        "file-history-snapshot"
            | "api-request-blob"
            | "api-request"
            | "api-request-shape"
            | "session-owner"
            | "tools-used"
            | "attachment"
            | "queue-operation"
            | "atis-latch"
            | "last-prompt"
            | "cost-state"
    )
}
fn known_metadata(kind: &str) -> bool {
    noise_kind(kind)
        || matches!(
            kind,
            "system" | "compact_boundary" | "mode" | "permission-mode" | "ai-title"
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn metadata_cannot_override_the_bound_session_or_hide_content()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let session = ProviderSessionId::new("bound-session")?;
        for value in [
            json!({"type":"file-history-snapshot","message":null}),
            json!({"type":"mode","sessionId":"foreign-session"}),
            json!({"type":"mode","sessionId":null}),
        ] {
            assert!(decode(&serde_json::to_vec(&value)?, &session).is_err());
        }
        for value in [
            json!({"type":"file-history-snapshot","snapshot":{}}),
            json!({"type":"api-request-blob","content":"native model traffic"}),
            json!({"type":"queue-operation","operation":"remove","content":"provider bookkeeping"}),
            json!({"type":"mode","sessionId":"bound-session"}),
        ] {
            assert!(decode(&serde_json::to_vec(&value)?, &session)?.is_some());
        }
        Ok(())
    }

    /// The records Claude Code 2.1 writes for a message typed while it works.
    #[test]
    fn only_what_a_person_typed_mid_turn_becomes_their_turn()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let session = ProviderSessionId::new("bound-session")?;
        let record = |prompt: Value, mode: &str, origin: Value, side: bool| {
            json!({"type":"attachment", "uuid":"typed-1", "sessionId":"bound-session",
                "isSidechain":side, "attachment":{"type":"queued_command", "prompt":prompt,
                "commandMode":mode, "origin":origin}})
        };
        let read = |value: Value| -> Result<TextRecord> {
            let bytes = serde_json::to_vec(&value).map_err(|_| invalid("test JSON"))?;
            decode(&bytes, &session)?.ok_or_else(|| invalid("a record"))
        };
        let person = || json!({"kind":"human"});
        let blocks = json!([{"type":"text","text":"Any language."},
            {"type":"image","source":{"type":"base64","data":"AA=="}}]);
        for prompt in [json!("Any language."), blocks] {
            let typed = read(record(prompt, "prompt", person(), false))?;
            assert_eq!(typed.role, se_store::Role::User);
            assert_eq!(typed.vendor_turn, "typed-1");
            assert_eq!(typed.text.as_str(), "Any language.");
        }
        let text = || json!("Any language.");
        for other in [
            record(text(), "prompt", json!({"kind":"peer"}), false),
            record(text(), "prompt", Value::Null, false),
            record(text(), "task-notification", person(), false),
            record(text(), "prompt", person(), true),
            record(json!([{"type":"new-shape"}]), "prompt", Value::Null, false),
            record(json!(""), "prompt", person(), false),
            json!({"type":"attachment","sessionId":"bound-session","attachment":{"type":"file"}}),
        ] {
            assert_eq!(read(other)?.role, se_store::Role::System);
        }
        // Passing over what a person typed would lose it without a word.
        let mut unnamed = record(text(), "prompt", person(), false);
        unnamed["uuid"] = Value::Null;
        let mut unbound = record(text(), "prompt", person(), false);
        unbound
            .as_object_mut()
            .and_then(|record| record.remove("sessionId"))
            .ok_or("no session to leave out")?;
        let mut foreign = record(text(), "prompt", person(), false);
        foreign["sessionId"] = json!("another-session");
        for lost in [
            record(json!([{"type":"new-shape"}]), "prompt", person(), false),
            record(json!([{"type":"text","text":7}]), "prompt", person(), false),
            record(Value::Null, "prompt", person(), false),
            record(
                json!("x".repeat(Body::MAX_BYTES + 1)),
                "prompt",
                person(),
                false,
            ),
            unnamed,
            unbound,
            foreign,
        ] {
            assert!(read(lost).is_err());
        }
        Ok(())
    }
}
