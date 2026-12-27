//! Bounded per-turn accumulation for `pi --mode rpc`, producing the same
//! `CompletedTurn` and `ActiveProgress` records consumed by `se-host`.
use super::{failure, permission::pi_tool_kind};
use crate::acp::{ActiveProgress, CapturedMessage, CompletedTurn, ProvisionalText, TurnItem};
use se_core::ops::continuity::recorded_for;
use se_types::Result;
use serde_json::{Value, json};

const MAX_TURN_BYTES: usize = 8 * 1024 * 1024;
const MAX_TURN_ITEMS: usize = 2048;
const MAX_TOOL_PAYLOAD_BYTES: usize = 256 * 1024;

pub(super) struct PiTurn {
    pub request: u64,
    pub input_key: String,
    pub input: String,
    pub messages: Vec<CapturedMessage>,
    pub stream_text: String,
    pub tools: Vec<Value>,
    pub refusals: Vec<String>,
    pub approvals: Vec<String>,
    pub order: Vec<TurnItem>,
    pub last_error: Option<String>,
    bytes: usize,
    reserved_items: usize,
}

impl PiTurn {
    pub fn new(request: u64, input_key: String, input: String) -> Result<Self> {
        let bytes = input_key.len() + input.len();
        if bytes > MAX_TURN_BYTES {
            return Err(failure("Pi turn", "input exceeds eight-MiB turn bound"));
        }
        Ok(Self {
            request,
            input_key,
            input,
            messages: Vec::new(),
            stream_text: String::new(),
            tools: Vec::new(),
            refusals: Vec::new(),
            approvals: Vec::new(),
            order: Vec::new(),
            last_error: None,
            bytes,
            reserved_items: 0,
        })
    }

    fn check_capacity(
        &self,
        base_bytes: usize,
        add_bytes: usize,
        add_items: usize,
    ) -> Result<usize> {
        let next_bytes = base_bytes
            .checked_add(add_bytes)
            .ok_or_else(|| failure("Pi turn", "turn byte count overflow"))?;
        let next_items = self
            .order
            .len()
            .saturating_add(self.reserved_items)
            .saturating_add(add_items);
        if next_bytes > MAX_TURN_BYTES || next_items > MAX_TURN_ITEMS {
            return Err(failure(
                "Pi turn",
                "turn exceeded capture bounds; stop and start a fresh turn",
            ));
        }
        Ok(next_bytes)
    }

    fn count(&mut self, add: usize) -> Result<()> {
        self.bytes = self.check_capacity(self.bytes, add, 1)?;
        Ok(())
    }

    pub fn push_text_delta(&mut self, delta: &str) -> Result<()> {
        if delta.is_empty() {
            return Ok(());
        }
        self.bytes = self.check_capacity(self.bytes, delta.len(), 0)?;
        self.stream_text.push_str(delta);
        Ok(())
    }

    pub fn commit_assistant_message(&mut self, message: &Value) -> Result<()> {
        let text = extract_message_text(message);
        if !text.is_empty() {
            let base_bytes = self.bytes.saturating_sub(self.stream_text.len());
            self.push_assistant_chunks(&text, base_bytes, text.len())?;
            self.stream_text.clear();
        } else if !self.stream_text.is_empty() {
            self.flush_stream()?;
        }
        let stop_reason = message.get("stopReason").and_then(Value::as_str);
        let error_msg = message
            .get("errorMessage")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty());
        if stop_reason == Some("error") || error_msg.is_some() {
            self.last_error = Some(error_msg.unwrap_or("provider turn failed").to_owned());
        } else if stop_reason != Some("aborted") {
            // A subsequent non-error assistant message (e.g. after Pi
            // auto-retried a transient rate limit) clears any prior retry error.
            self.last_error = None;
        }
        Ok(())
    }

    fn push_assistant_chunks(
        &mut self,
        text: &str,
        base_bytes: usize,
        extra_text_bytes: usize,
    ) -> Result<()> {
        let chunks = split_utf8_chunks(text, se_types::Body::MAX_BYTES);
        let item_bytes = chunks
            .len()
            .checked_mul(std::mem::size_of::<TurnItem>())
            .ok_or_else(|| failure("Pi turn", "turn byte count overflow"))?;
        let add_bytes = extra_text_bytes
            .checked_add(item_bytes)
            .ok_or_else(|| failure("Pi turn", "turn byte count overflow"))?;
        let next_bytes = self.check_capacity(base_bytes, add_bytes, chunks.len())?;
        self.bytes = next_bytes;
        for chunk in chunks {
            let index = self.messages.len();
            self.messages.push(CapturedMessage {
                role: "assistant".into(),
                text: chunk.to_owned(),
            });
            self.order.push(TurnItem::Message { index });
        }
        Ok(())
    }

    pub fn record_tool(&mut self, payload: &Value, ended: bool) -> Result<()> {
        let id = payload
            .get("toolCallId")
            .and_then(Value::as_str)
            .unwrap_or("");
        let name = payload
            .get("toolName")
            .and_then(Value::as_str)
            .unwrap_or("tool");
        let (variant, status, field, val) = if ended {
            let failed = payload
                .get("isError")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            (
                "tool_call_update",
                if failed { "failed" } else { "completed" },
                "rawOutput",
                payload.get("result"),
            )
        } else {
            ("tool_call", "in_progress", "rawInput", payload.get("args"))
        };
        let bounded_val = match val {
            Some(v) => {
                // `bytes` records the serialized JSON payload length without allocating a copy.
                let raw_len = json_byte_len(v)
                    .map_err(|_| failure("Pi tool", "tool payload serialization failed"))?;
                if raw_len > MAX_TOOL_PAYLOAD_BYTES {
                    json!({"omitted": true, "bytes": raw_len})
                } else {
                    v.clone()
                }
            }
            None => Value::Null,
        };
        let update = json!({
            "sessionUpdate": variant,
            "toolCallId": id,
            "title": name,
            "kind": pi_tool_kind(name),
            "status": status,
            field: bounded_val,
        });
        let size = json_byte_len(&update)
            .map_err(|_| failure("Pi tool", "tool update serialization failed"))?;
        self.count(size + std::mem::size_of::<TurnItem>())?;
        let index = self.tools.len();
        self.tools.push(update);
        self.order.push(TurnItem::Tool { index });
        Ok(())
    }

    pub fn record_refusal(&mut self, reason: String) -> Result<()> {
        self.count(reason.len() + std::mem::size_of::<TurnItem>())?;
        let index = self.refusals.len();
        self.refusals.push(reason);
        self.order.push(TurnItem::Refusal { index });
        Ok(())
    }

    pub fn flushable_order_len(&self) -> usize {
        self.order
            .iter()
            .rposition(|item| !matches!(item, TurnItem::Message { .. }))
            .map_or(0, |last| last + 1)
    }

    pub fn active_progress(&self, from_order: usize) -> Option<ActiveProgress> {
        let flushed_to = self.flushable_order_len();
        (flushed_to > from_order).then(|| ActiveProgress {
            request: self.request,
            input_key: self.input_key.clone(),
            input: self.input.clone(),
            messages: self.messages.clone(),
            tools: self.tools.clone(),
            refusals: self.refusals.clone(),
            approvals: self.approvals.clone(),
            unrecognized: Vec::new(),
            notes: Vec::new(),
            order: self.order[..flushed_to].to_vec(),
            flushed_to,
        })
    }

    pub fn preview(&self) -> ProvisionalText {
        let total =
            self.messages.iter().map(|m| m.text.len()).sum::<usize>() + self.stream_text.len();
        let mut skip = total.saturating_sub(8192);
        let mut text = String::new();
        for piece in self
            .messages
            .iter()
            .map(|m| m.text.as_str())
            .chain(std::iter::once(self.stream_text.as_str()))
        {
            if skip >= piece.len() {
                skip -= piece.len();
                continue;
            }
            while !piece.is_char_boundary(skip) {
                skip += 1;
            }
            text.push_str(&piece[skip..]);
            skip = 0;
        }
        ProvisionalText {
            omitted_bytes: (total - text.len()) as u64,
            total_bytes: total as u64,
            text,
        }
    }

    /// Flushes any buffered streaming text into a finalized assistant message.
    /// Checks turn bounds before mutating `stream_text` so an overflow leaves
    /// the active turn and its provisional text intact for interrupted capture.
    pub fn flush_stream(&mut self) -> Result<()> {
        if !self.stream_text.is_empty() {
            // Streamed text bytes were already charged by `push_text_delta`.
            let leftover = std::mem::take(&mut self.stream_text);
            if let Err(err) = self.push_assistant_chunks(&leftover, self.bytes, 0) {
                self.stream_text = leftover;
                return Err(err);
            }
        }
        Ok(())
    }

    pub fn into_completed(self, stop_reason: String) -> CompletedTurn {
        CompletedTurn {
            request: self.request,
            input_key: self.input_key,
            input: self.input,
            messages: self.messages,
            tools: self.tools,
            refusals: self.refusals,
            approvals: self.approvals,
            unrecognized: Vec::new(),
            notes: Vec::new(),
            order: self.order,
            stop_reason,
            autonomous: false,
            prompt_error: None,
        }
    }

    pub fn interrupted_prefix(&self) -> Value {
        json!({
            "input_key": self.input_key,
            "input": recorded_for(se_store::Role::User, &self.input),
            "messages": self.messages,
            "provisional_stream": self.stream_text,
            "tools": self.tools,
            "refusals": self.refusals,
            "approvals": self.approvals,
            "order": self.order,
        })
    }
}

pub(super) fn extract_message_text(message: &Value) -> String {
    match message.get("content") {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(blocks)) => blocks
            .iter()
            .filter(|b| b.get("type").and_then(Value::as_str) == Some("text"))
            .filter_map(|b| b.get("text").and_then(Value::as_str))
            .collect(),
        _ => String::new(),
    }
}

#[must_use]
pub(super) struct AuditSlot {
    max_text_bytes: usize,
    reserved_bytes: usize,
}

impl PiTurn {
    /// Reserves bounded byte and item capacity when a permission is admitted as
    /// pending so later approval, denial, cancellation, or deferred settlement
    /// can commit the audit record infallibly.
    pub fn reserve_audit_slot(&mut self, max_text_bytes: usize) -> Result<AuditSlot> {
        let reserved_bytes = max_text_bytes
            .checked_add(std::mem::size_of::<TurnItem>())
            .ok_or_else(|| failure("Pi turn", "turn byte count overflow"))?;
        self.count(reserved_bytes)?;
        self.reserved_items = self.reserved_items.saturating_add(1);
        Ok(AuditSlot {
            max_text_bytes,
            reserved_bytes,
        })
    }

    pub fn release_audit_slot(&mut self, slot: AuditSlot) {
        self.bytes = self.bytes.saturating_sub(slot.reserved_bytes);
        self.reserved_items = self.reserved_items.saturating_sub(1);
    }

    pub fn commit_audit_slot(&mut self, slot: AuditSlot, approved: bool, detail: String) {
        let detail = crate::tool_capture::redact::cap_utf8(&detail, slot.max_text_bytes);
        let actual = detail.len() + std::mem::size_of::<TurnItem>();
        self.bytes = self.bytes.saturating_sub(slot.reserved_bytes) + actual;
        self.reserved_items = self.reserved_items.saturating_sub(1);
        if approved {
            let index = self.approvals.len();
            self.approvals.push(detail);
            self.order.push(TurnItem::Approval { index });
        } else {
            let index = self.refusals.len();
            self.refusals.push(detail);
            self.order.push(TurnItem::Refusal { index });
        }
    }
}

struct ByteCounter(usize);

impl std::io::Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn json_byte_len(value: &Value) -> std::result::Result<usize, serde_json::Error> {
    let mut counter = ByteCounter(0);
    serde_json::to_writer(&mut counter, value)?;
    Ok(counter.0)
}

fn split_utf8_chunks(text: &str, max_bytes: usize) -> Vec<&str> {
    let mut chunks = Vec::new();
    let mut offset = 0;
    while offset < text.len() {
        let mut end = offset.saturating_add(max_bytes).min(text.len());
        while end > offset && !text.is_char_boundary(end) {
            end -= 1;
        }
        if end == offset {
            end = text[offset..]
                .chars()
                .next()
                .map_or(text.len(), |c| offset + c.len_utf8());
        }
        chunks.push(&text[offset..end]);
        offset = end;
    }
    chunks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_slot_reserves_item_ceiling_before_commit_and_enforces_byte_cap() -> Result<()> {
        let mut turn = PiTurn::new(1, "k".into(), "hi".into())?;
        for _ in 0..(MAX_TURN_ITEMS - 1) {
            turn.record_refusal("r".into())?;
        }
        let slot = turn.reserve_audit_slot(16)?;
        assert!(turn.record_refusal("overflow".into()).is_err());
        turn.release_audit_slot(slot);
        let slot2 = turn.reserve_audit_slot(16)?;
        turn.commit_audit_slot(slot2, true, "0123456789abcdefghijklmnopqrstuvwxyz".into());
        assert_eq!(turn.order.len(), MAX_TURN_ITEMS);
        assert!(turn.approvals[0].len() <= 16);
        Ok(())
    }

    #[test]
    fn flush_stream_splits_large_utf8_stream_into_body_bounded_chunks() -> Result<()> {
        let mut turn = PiTurn::new(1, "k".into(), "hi".into())?;
        // Leading 1-byte 'x' forces 1 MiB Body::MAX_BYTES cuts to land inside a 2-byte UTF-8 char.
        turn.push_text_delta("x")?;
        let chunk = "\u{00e9}".repeat(256 * 1024); // 512 KiB of 2-byte UTF-8 chars
        let mut expected = String::from("x");
        for _ in 0..10 {
            turn.push_text_delta(&chunk)?;
            expected.push_str(&chunk);
        }
        turn.flush_stream()?;
        let completed = turn.into_completed("end_turn".into());
        assert_eq!(completed.messages.len(), 6);
        let mut reassembled = String::new();
        for msg in &completed.messages {
            assert!(msg.text.len() <= se_types::Body::MAX_BYTES);
            se_types::Body::new(msg.text.clone())?;
            reassembled.push_str(&msg.text);
        }
        assert_eq!(reassembled, expected);
        Ok(())
    }
}
