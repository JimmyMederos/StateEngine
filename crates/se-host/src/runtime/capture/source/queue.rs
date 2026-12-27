//! Finite pending native inputs. The cache advances only at a source cursor
//! returned to the writer; a failed commit rebuilds rather than losing input.
use super::*;
use se_core::ops::{
    continuity::recorded_for,
    queued_input::{Delivery, Outcome, QueuedInput},
    transcript::{Position, Record},
};
use serde_json::Value;
#[derive(Clone, Default)]
pub(in crate::runtime::capture) struct Tracker {
    pending: Vec<Prompt>,
    bytes: usize,
}
#[derive(Clone)]
struct Prompt {
    text: std::sync::Arc<str>,
    operation: Outcome,
    matched: bool,
    position: Position,
}
impl Tracker {
    pub(super) fn observe(&mut self, bytes: &[u8], position: Position) -> Result<Vec<Record>> {
        if bytes.trim_ascii().is_empty() {
            return Ok(Vec::new());
        }
        let value: Value = serde_json::from_slice(bytes)
            .map_err(|_| SeError::invalid("queue provenance", "a complete native JSON record"))?;
        let kind = value.get("type").and_then(Value::as_str);
        let mut outcomes = Vec::new();
        if kind == Some("queue-operation") {
            match value.get("operation").and_then(Value::as_str) {
                Some("enqueue") => {
                    if let Some(record) = self.observe_enqueue(&value, position)? {
                        outcomes.push(record);
                    }
                }
                Some("dequeue") => {
                    if let Some(index) = self
                        .pending
                        .iter()
                        .position(|p| p.operation == Outcome::Unresolved)
                    {
                        outcomes.push(self.resolve(index, Outcome::Dequeued, None, &position));
                    }
                }
                Some("remove") => {
                    if let Some(record) = self.observe_remove(&value, position)? {
                        outcomes.push(record);
                    }
                }
                _ => (),
            }
        } else if kind == Some("user")
            && value.get("isSidechain").and_then(Value::as_bool) != Some(true)
        {
            self.observe_user_delivery(&value, &position, &mut outcomes);
        }
        if outcomes.len() > 32 {
            return Err(SeError::invalid(
                "queue outcomes",
                "at most 32 exact outcomes per native record",
            ));
        }
        Ok(outcomes)
    }

    fn observe_enqueue(&mut self, value: &Value, position: Position) -> Result<Option<Record>> {
        // Stock Claude also writes queue bookkeeping without input.
        // The scanner counts it; no prompt or outcome can be inferred.
        let Some(content) = value.get("content") else {
            return Ok(None);
        };
        let text = content
            .as_str()
            .ok_or_else(|| SeError::invalid("queued input", "the native enqueue string"))?;
        if text.is_empty() {
            return Err(SeError::invalid("queued input", "nonempty native input"));
        }
        while self.pending.len() >= 4096
            || text.len() > (16 * 1024 * 1024usize).saturating_sub(self.bytes)
        {
            let completed = self
                .pending
                .iter()
                .position(|prompt| prompt.operation != Outcome::Unresolved);
            let Some(completed) = completed else {
                return Err(SeError::invalid(
                    "pending queued input",
                    "at most 4096 unresolved inputs and 16 MiB; preserve the source cursor and resolve pending input",
                ));
            };
            // Resolved-operation FIFO: under entry/text pressure,
            // retire the oldest native queue outcome, even if delivery
            // stays unknown. Its durable provenance is never changed.
            // An unresolved native queue operation is never retired.
            let retired = self.pending.remove(completed);
            self.bytes -= retired.text.len();
        }
        self.bytes += text.len();
        self.pending.push(Prompt {
            text: text.into(),
            operation: Outcome::Unresolved,
            matched: false,
            position: position.clone(),
        });
        let mut record = Record::new("queue-operation", Some("enqueue"));
        record.position = position.clone();
        record.queued_input = Some(QueuedInput {
            enqueue: Some(position),
            outcome: Outcome::Unresolved,
            reason: None,
            delivery: Delivery::Unresolved,
            outcome_position: None,
            text: Some(recorded_for(se_store::Role::User, text).into_owned()),
        });
        Ok(Some(record))
    }

    fn observe_remove(&mut self, value: &Value, position: Position) -> Result<Option<Record>> {
        let Some(content) = value.get("content") else {
            return Ok(None);
        };
        let text = content
            .as_str()
            .ok_or_else(|| SeError::invalid("native queue remove", "the native input string"))?;
        let reason = match value.get("reason") {
            None | Some(Value::Null) => None,
            Some(Value::String(reason)) if reason.len() <= 4096 && !reason.contains('\0') => {
                Some(reason.clone())
            }
            _ => {
                return Err(SeError::invalid(
                    "native queue reason",
                    "a bounded native reason string",
                ));
            }
        };
        let index = self
            .pending
            .iter()
            .position(|p| p.text.as_ref() == text && p.operation == Outcome::Unresolved)
            .or_else(|| self.pending.iter().rposition(|p| p.text.as_ref() == text));
        if let Some(index) = index {
            return Ok(Some(self.resolve(
                index,
                Outcome::Removed,
                reason,
                &position,
            )));
        }
        // Native logs can start after enqueue, remove transformed
        // text, or outlive a resolved-operation correlation window.
        // Retain the operation without inventing an enqueue relationship.
        let mut record = Record::new("queue-operation", Some("remove"));
        record.position = position.clone();
        let delivery = if matches!(
            reason.as_deref(),
            Some("absorbed_mid_turn" | "delivered_to_agent")
        ) {
            Delivery::NativeReason
        } else {
            Delivery::Unresolved
        };
        record.queued_input = Some(QueuedInput {
            enqueue: None,
            outcome: Outcome::Removed,
            reason,
            delivery,
            outcome_position: Some(position),
            text: Some(recorded_for(se_store::Role::User, text).into_owned()),
        });
        Ok(Some(record))
    }

    fn observe_user_delivery(
        &mut self,
        value: &Value,
        position: &Position,
        outcomes: &mut Vec<Record>,
    ) {
        let content = value.pointer("/message/content");
        let text = match content {
            Some(Value::String(text)) => text.clone(),
            Some(Value::Array(parts)) => parts
                .iter()
                .filter(|b| b.get("type").and_then(Value::as_str) == Some("text"))
                .filter_map(|b| b.get("text").and_then(Value::as_str))
                .collect::<String>(),
            _ => String::new(),
        };
        // A native prompt may wrap several inputs. Require their complete
        // bytes at line boundaries; a substring or quote is not delivery.
        let mut index = 0;
        while index < self.pending.len() {
            if !self.pending[index].matched
                && anchored_input(&text, self.pending[index].text.as_ref())
            {
                outcomes.push(self.resolve(index, Outcome::Delivered, None, position));
            }
            index += 1;
        }
    }
    fn resolve(
        &mut self,
        index: usize,
        outcome: Outcome,
        reason: Option<String>,
        position: &Position,
    ) -> Record {
        let prompt = &mut self.pending[index];
        if outcome == Outcome::Delivered {
            prompt.matched = true;
        } else {
            prompt.operation = outcome;
        }
        let mut record = Record::new(
            "queue-operation",
            Some(match outcome {
                Outcome::Removed => "remove",
                Outcome::Dequeued => "dequeue",
                _ => "delivered",
            }),
        );
        record.position = position.clone();
        let delivery = if outcome == Outcome::Delivered {
            Delivery::UserRecord
        } else if matches!(
            reason.as_deref(),
            Some("absorbed_mid_turn" | "delivered_to_agent")
        ) {
            Delivery::NativeReason
        } else {
            Delivery::Unresolved
        };
        record.queued_input = Some(QueuedInput {
            enqueue: Some(prompt.position.clone()),
            outcome,
            reason,
            delivery,
            outcome_position: Some(position.clone()),
            text: None,
        });
        record
    }
}
fn anchored_input(text: &str, input: &str) -> bool {
    text.match_indices(input).any(|(start, _)| {
        let end = start + input.len();
        (start == 0 || text.as_bytes()[start - 1] == b'\n')
            && (end == text.len()
                || text.as_bytes()[end] == b'\n'
                || text[end..].starts_with("\r\n"))
    })
}
pub(super) fn restore(
    source: &mut BoundTranscript,
    offset: u64,
    deadline: &Deadline,
) -> Result<Tracker> {
    if let Some((_, state)) = source.queue.iter().find(|(at, _)| *at == offset) {
        return Ok(state.clone());
    }
    let mut state = Tracker::default();
    let mut position = 0;
    let mut start = 0;
    let mut line = LineBuffer::default();
    while position < offset {
        deadline.remaining()?;
        let chunk = source
            .pin
            .read_at(position, (offset - position).min(CHUNK as u64) as usize)
            .map_err(native_error)?;
        if chunk.bytes.is_empty() {
            return Err(SeError::invalid(
                "queue recovery",
                "the original complete captured prefix",
            ));
        }
        for byte in chunk.bytes {
            position += 1;
            if line.push(byte, "queue recovery line")? {
                state.observe(
                    line.bytes(),
                    Position {
                        offset: start,
                        length: position - start,
                    },
                )?;
                start = position;
                line.clear();
            }
        }
    }
    if !line.is_empty() {
        return Err(SeError::invalid(
            "queue recovery",
            "a complete native prefix",
        ));
    }
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn textless_queue_bookkeeping_has_no_input_or_outcome()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut tracker = Tracker::default();
        for operation in ["enqueue", "dequeue", "remove"] {
            let bytes =
                serde_json::to_vec(&json!({"type":"queue-operation", "operation":operation}))?;
            assert!(
                tracker
                    .observe(
                        &bytes,
                        Position {
                            offset: 0,
                            length: 1
                        }
                    )?
                    .is_empty()
            );
            assert!(tracker.pending.is_empty());
            assert_eq!(tracker.bytes, 0);
        }
        for operation in ["enqueue", "remove"] {
            for content in [Value::Null, json!(42), json!([])] {
                let bytes = serde_json::to_vec(
                    &json!({"type":"queue-operation", "operation":operation, "content":content}),
                )?;
                assert!(
                    tracker
                        .observe(
                            &bytes,
                            Position {
                                offset: 0,
                                length: 1
                            }
                        )
                        .is_err()
                );
            }
        }
        Ok(())
    }
    #[test]
    fn queue_operations_do_not_infer_cancellation_or_replace_user_delivery()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut tracker = Tracker::default();
        let enqueue = tracker.observe(
            &serde_json::to_vec(
                &json!({"type":"queue-operation","operation":"enqueue","content":"queued text"}),
            )?,
            Position {
                offset: 0,
                length: 10,
            },
        )?;
        let saved = enqueue[0]
            .queued_input
            .as_ref()
            .ok_or("enqueue provenance absent")?;
        assert_eq!(saved.text.as_deref(), Some("queued text"));
        assert_eq!(saved.delivery, Delivery::Unresolved);
        let removed=tracker.observe(&serde_json::to_vec(&json!({"type":"queue-operation","operation":"remove","content":"queued text","reason":"absorbed_mid_turn"}))?,Position{offset:10,length:10})?;
        let operation = removed[0]
            .queued_input
            .as_ref()
            .ok_or("remove link absent")?;
        assert_eq!(operation.enqueue, saved.enqueue);
        assert_eq!(operation.outcome, Outcome::Removed);
        assert_eq!(operation.reason.as_deref(), Some("absorbed_mid_turn"));
        assert_eq!(operation.delivery, Delivery::NativeReason);
        let delivered = tracker.observe(
            &serde_json::to_vec(
                &json!({"type":"user","message":{"content":"wrapper\nqueued text\nwrapper"}}),
            )?,
            Position {
                offset: 20,
                length: 10,
            },
        )?;
        let delivery = delivered[0]
            .queued_input
            .as_ref()
            .ok_or("user delivery link absent")?;
        assert_eq!(delivery.enqueue, saved.enqueue);
        assert_eq!(delivery.delivery, Delivery::UserRecord);
        assert_eq!(delivery.outcome, Outcome::Delivered);
        assert!(
            tracker
                .observe(
                    &serde_json::to_vec(
                        &json!({"type":"user","message":{"content":"quoted queued text"}})
                    )?,
                    Position {
                        offset: 30,
                        length: 10
                    }
                )?
                .is_empty()
        );
        let orphan = tracker.observe(&serde_json::to_vec(&json!({"type":"queue-operation","operation":"remove","content":"not enqueued here","reason":"absorbed_mid_turn"}))?, Position{offset:40,length:10})?;
        let orphan = orphan[0]
            .queued_input
            .as_ref()
            .ok_or("orphan remove lost")?;
        assert!(orphan.enqueue.is_none());
        assert_eq!(orphan.text.as_deref(), Some("not enqueued here"));
        orphan.validate()?;
        let repeated = tracker.observe(&serde_json::to_vec(&json!({"type":"queue-operation","operation":"remove","content":"queued text","reason":"absorbed_mid_turn"}))?, Position{offset:50,length:10})?;
        assert_eq!(repeated.len(), 1);
        Ok(())
    }
    /// A launch task can be queued like any input. Its saved copy leaves out
    /// the earlier conversation its header quotes; the native text still
    /// matches what was delivered.
    #[test]
    fn a_queued_launch_is_saved_without_the_conversation_it_quotes()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let sent = "StateEngine seat: lead (ag_1)\nYour earlier conversation stopped at noon. Last request: \"Buy zinc\" Call stateengine_resume if your task continues it.\n\nFix it";
        let mut tracker = Tracker::default();
        let mut observe = |value: Value, offset| -> Result<Vec<Record>> {
            let at = Position { offset, length: 1 };
            tracker.observe(value.to_string().as_bytes(), at)
        };
        let operation = |name: &str, content: &str| json!({"type":"queue-operation","operation":name,"content":content});
        let queued = observe(operation("enqueue", sent), 0)?;
        let delivered = observe(json!({"type":"user","message":{"content":sent}}), 1)?;
        let orphan = observe(operation("remove", &format!("{sent} now")), 2)?;
        let text = |rows: &[Record]| rows[0].queued_input.as_ref().and_then(|it| it.text.clone());
        let saved = "StateEngine seat: lead (ag_1)\n\nFix it";
        assert_eq!(text(&queued).as_deref(), Some(saved));
        assert_eq!(text(&orphan), Some(format!("{saved} now")));
        let outcome = delivered[0].queued_input.as_ref().map(|it| it.outcome);
        assert_eq!(outcome, Some(Outcome::Delivered));
        Ok(())
    }
    #[test]
    fn completed_history_releases_both_entry_and_text_capacity()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        for completion in ["user", "native", "dequeue-only"] {
            for padding in [String::new(), "x".repeat(se_types::Body::MAX_BYTES / 2)] {
                let mut tracker = Tracker::default();
                let count = if padding.is_empty() {
                    4100
                } else {
                    16 * 1024 * 1024 / padding.len() + 10
                };
                let mut offset = 0;
                for i in 0..count {
                    let text = format!("queued-{i}:{padding}");
                    let values = if completion == "native" {
                        vec![
                            json!({"type":"queue-operation","operation":"enqueue","content":text}),
                            json!({"type":"queue-operation","operation":"remove","content":text,"reason":"absorbed_mid_turn"}),
                        ]
                    } else if completion == "user" {
                        vec![
                            json!({"type":"queue-operation","operation":"enqueue","content":text}),
                            json!({"type":"queue-operation","operation":"dequeue"}),
                            json!({"type":"user","message":{"content":text}}),
                        ]
                    } else {
                        vec![
                            json!({"type":"queue-operation","operation":"enqueue","content":text}),
                            json!({"type":"queue-operation","operation":"dequeue"}),
                            json!({"type":"user","isSidechain":true,"message":{"content":text}}),
                        ]
                    };
                    for value in values {
                        let rows = tracker.observe(
                            &serde_json::to_vec(&value)?,
                            Position { offset, length: 1 },
                        )?;
                        if value.get("isSidechain").is_some() {
                            assert!(rows.is_empty());
                        } else {
                            assert_eq!(rows.len(), 1);
                            let provenance =
                                rows[0].queued_input.as_ref().ok_or("provenance absent")?;
                            provenance.validate()?;
                            if completion == "dequeue-only" {
                                assert_eq!(provenance.delivery, Delivery::Unresolved);
                            }
                        }
                        offset += 1;
                    }
                }
                assert!(tracker.pending.len() <= 4096);
                assert!(tracker.bytes <= 16 * 1024 * 1024);
                assert!(
                    tracker
                        .pending
                        .iter()
                        .all(|p| p.operation != Outcome::Unresolved)
                );
                if completion == "dequeue-only" {
                    assert!(tracker.pending.iter().all(|p| !p.matched));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn delivery_requires_the_whole_input_at_native_line_boundaries() {
        assert!(!anchored_input("bookkeeping", "ok"));
        assert!(!anchored_input("quoted \"ok\"", "ok"));
        assert!(!anchored_input("prefix queued text suffix", "queued text"));
        assert!(anchored_input("ok", "ok"));
        assert!(anchored_input("header\nok\nfooter", "ok"));
        assert!(anchored_input("header\r\nok\r\nfooter", "ok"));
        assert!(anchored_input("header\none\ntwo\nfooter", "one\ntwo"));
    }

    #[test]
    fn unresolved_native_queue_operations_never_expire()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut tracker = Tracker::default();
        let bytes = serde_json::to_vec(
            &json!({"type":"queue-operation","operation":"enqueue","content":"pending"}),
        )?;
        for offset in 0..4096 {
            tracker.observe(&bytes, Position { offset, length: 1 })?;
        }
        assert!(
            tracker
                .observe(
                    &bytes,
                    Position {
                        offset: 4096,
                        length: 1
                    }
                )
                .is_err()
        );
        assert_eq!(tracker.pending.len(), 4096);
        assert!(
            tracker
                .pending
                .iter()
                .all(|p| p.operation == Outcome::Unresolved)
        );
        Ok(())
    }
}
