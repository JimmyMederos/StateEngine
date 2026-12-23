//! A sealed turn is still retained until its canonical messages are read back.
use super::*;
use crate::acp::{TurnItem, TurnNote, TurnNoteKind};
use crate::harness::tool_capture::{self, Fact};
use se_core::ops::transcript::{Position, Record};
use se_store::{Role, TRANSCRIPT_EVENT_PREFIX as EVENT};
use sha2::{Digest, Sha256};

pub struct Item {
    pub vendor: String,
    pub role: Role,
    pub bytes: Vec<u8>,
    pub facts: Vec<Fact>,
    content: Content,
}
/// What an item's durable history record says, beyond its exact source bytes.
enum Content {
    /// A message, or the system text of an interrupted prompt.
    Text(String),
    /// A tool update, described by its facts.
    Tool,
    /// A protocol tool permission request refused by the saved preset.
    PermissionRefusal(String),
    /// A protocol tool permission request explicitly approved by the Owner.
    PermissionApproval(String),
    /// A session update this client does not interpret, kept by variant name.
    Unrecognized { variant: String, message: String },
    /// An agent-initiated post-answer update recorded outside user prompts.
    AutonomousMessage(String),
    /// A bounded sanitized diagnostic note (helper update, echo divergence, truncation).
    Note { kind: &'static str, message: String },
    /// Durable boundary emitted only when `session/prompt` finishes and is sealed.
    TurnCompleted,
}
/// The largest unrecognised update copied into history. A larger one records
/// only its size and digest.
const UNRECOGNIZED_HISTORY_BYTES: usize = 65536;
pub const AUTONOMOUS_PREFIX: &str = "Agent went on by itself: ";
pub const AUTONOMOUS_CONT_PREFIX: &str = "Agent went on by itself (continued): ";

pub fn strip_autonomous_prefix(text: &str) -> Option<&str> {
    text.strip_prefix(AUTONOMOUS_PREFIX)
        .or_else(|| text.strip_prefix(AUTONOMOUS_CONT_PREFIX))
}
impl Item {
    pub fn body(&self, position: Position) -> Result<Body> {
        let (kind, subtype, message) = match &self.content {
            Content::Text(text) if self.role != Role::System => return Body::new(text.clone()),
            Content::Text(text) => ("acp-interrupted-prefix", None, Some(text)),
            Content::Tool => ("acp-tool-update", None, None),
            Content::PermissionRefusal(text) => ("acp-permission-refusal", None, Some(text)),
            Content::PermissionApproval(text) => ("acp-permission-approval", None, Some(text)),
            Content::Unrecognized { variant, message } => (
                "acp-unrecognized-update",
                Some(variant.as_str()),
                Some(message),
            ),
            Content::AutonomousMessage(text) => ("acp-autonomous-update", None, Some(text)),
            Content::Note { kind, message } => (*kind, None, Some(message)),
            Content::TurnCompleted => ("acp-turn-completed", None, None),
        };
        let mut record = Record::new(kind, subtype);
        record.message = message.cloned();
        record.position = position;
        record.body()
    }
}
impl Binding {
    /// An interrupted prompt must survive independently of this live binding.
    /// Split the complete JSON on UTF-8 boundaries; no byte is truncated and
    /// every fragment stays below the canonical body's one-MiB limit. The
    /// notice opens with `ended`, what is proved to have cut the prompt short.
    pub fn interrupted_items(&self, ended: &str) -> Result<Option<Vec<Item>>> {
        if self.interrupted_captured.load(Ordering::Acquire) {
            return Ok(Some(Vec::new()));
        }
        // Freeze before the first write. Late transport diagnostics must not
        // change an already committed fragment during a partial-write retry.
        let mut saved = self
            .interrupted_prefix
            .lock()
            .map_err(|_| error("interrupted capture state poisoned"))?;
        if saved.is_none() {
            let Some((key, prefix)) = self.session.interrupted_prefix()? else {
                return Ok(None);
            };
            let notice = format!(
                "{ended} before this prompt completed. These observations are partial; input acceptance and a terminal reply are unproved."
            );
            *saved = Some((key, serde_json::to_string(&prefix).map_err(error)?, notice));
        }
        let (key, payload, notice) = saved
            .as_ref()
            .ok_or_else(|| error("original interrupted prefix absent"))?;
        let mut fragments = Vec::new();
        let mut offset = 0;
        while offset < payload.len() {
            let mut end = (offset + 64 * 1024).min(payload.len());
            while !payload.is_char_boundary(end) {
                end -= 1;
            }
            fragments.push(&payload[offset..end]);
            offset = end;
        }
        let count = fragments.len();
        let items = fragments
            .into_iter()
            .enumerate()
            .map(|(part, fragment)| {
                let body = serde_json::to_string(&json!({
                    "schema":"se.acp-interrupted-prefix-part/v1",
                    "notice":notice,
                    "part":part,"parts":count,"fragment":fragment,
                }))
                .map_err(error)?;
                Ok(Item {
                    vendor: vendor(EVENT, key, &format!("interrupted/{part}")),
                    role: Role::System,
                    bytes: body.as_bytes().to_vec(),
                    facts: Vec::new(),
                    content: Content::Text(body),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Some(items))
    }
    pub fn acknowledge_interrupted(&self, end: u64) {
        self.capture_offset.store(end, Ordering::Release);
        self.interrupted_captured.store(true, Ordering::Release);
    }
    pub fn require_capture_settled(&self) -> Result<()> {
        let observed = self.session.observe()?;
        if !observed.completed.is_empty()
            || observed.autonomous_pending
            || (observed.active_input.is_some()
                && !self.interrupted_captured.load(Ordering::Acquire))
        {
            return Err(error(
                "The observed protocol prefix still awaits durable capture. Preserve the original binding and resolve the reported capture failure before retrying stop for this agent.",
            ));
        }
        Ok(())
    }
    pub fn source(&self) -> Result<Vec<u8>> {
        self.incarnation
            .lock()
            .map_err(|_| error("source state poisoned"))?
            .clone()
            .ok_or_else(|| error("the initialized source binding is absent"))
    }
    pub fn offset(&self) -> u64 {
        self.capture_offset.load(Ordering::Acquire)
    }
    pub fn mark_failure_reported(&self) {
        self.failure_reported.store(true, Ordering::Release);
    }
    fn flushed_for(&self, input_key: &str) -> Result<usize> {
        Ok(self
            .flushed_active
            .lock()
            .map_err(|_| error("active capture state poisoned"))?
            .as_ref()
            .filter(|(key, _)| key == input_key)
            .map_or(0, |(_, count)| *count))
    }
    pub(super) fn has_unflushed_active(&self, observed: &crate::acp::Observation) -> bool {
        observed.active_flushable > 0
            && observed
                .active_input
                .as_deref()
                .is_some_and(|k| observed.active_flushable > self.flushed_for(k).unwrap_or(0))
    }
    /// Permanently sealed items from the active turn that have not yet been
    /// committed to canonical capture.
    pub fn active_items(&self) -> Result<Option<(String, usize, Vec<Item>)>> {
        let Some(input_key) = self.session.observe()?.active_input else {
            return Ok(None);
        };
        let from_order = self.flushed_for(&input_key)?;
        let Some(p) = self.session.active_progress(&input_key, from_order)? else {
            return Ok(None);
        };
        let items = collect_items(TurnSlice {
            request: p.request,
            input_key: &p.input_key,
            input: &p.input,
            messages: &p.messages,
            tools: &p.tools,
            refusals: &p.refusals,
            approvals: &p.approvals,
            unrecognized: &p.unrecognized,
            notes: &p.notes,
            order: &p.order,
            from_order,
            autonomous: false,
            cwd: &self.cwd,
        })?;
        Ok(Some((p.input_key, p.flushed_to, items)))
    }
    pub fn acknowledge_active(&self, input_key: String, flushed_to: usize, end: u64) -> Result<()> {
        *self
            .flushed_active
            .lock()
            .map_err(|_| error("active capture state poisoned"))? = Some((input_key, flushed_to));
        self.capture_offset.store(end, Ordering::Release);
        Ok(())
    }
    pub fn acknowledge(&self, request: u64, end: u64) -> Result<()> {
        let input_key = self.session.completed(request).ok().map(|t| t.input_key);
        self.session.acknowledge(request)?;
        if let Ok(mut guard) = self.flushed_active.lock()
            && guard
                .as_ref()
                .is_some_and(|(key, _)| input_key.as_deref() == Some(key.as_str()))
        {
            *guard = None;
        }
        self.capture_offset.store(end, Ordering::Release);
        Ok(())
    }
    pub fn items(&self, request: u64) -> Result<Vec<Item>> {
        let turn = self.session.completed(request)?;
        let from_order = self.flushed_for(&turn.input_key)?;
        let mut items = collect_items(TurnSlice {
            request: turn.request,
            input_key: &turn.input_key,
            input: &turn.input,
            messages: &turn.messages,
            tools: &turn.tools,
            refusals: &turn.refusals,
            approvals: &turn.approvals,
            unrecognized: &turn.unrecognized,
            notes: &turn.notes,
            order: &turn.order,
            from_order,
            autonomous: turn.autonomous,
            cwd: &self.cwd,
        })?;
        let settled = serde_json::to_vec(&json!({
            "input": turn.input_key,
            "item": "completed",
        }))
        .map_err(error)?;
        items.push(system_item(
            &turn.input_key,
            "completed",
            settled,
            Content::TurnCompleted,
        ));
        Ok(items)
    }
}
struct TurnSlice<'a> {
    request: u64,
    input_key: &'a str,
    input: &'a str,
    messages: &'a [CapturedMessage],
    tools: &'a [serde_json::Value],
    refusals: &'a [String],
    approvals: &'a [String],
    unrecognized: &'a [serde_json::Value],
    notes: &'a [TurnNote],
    order: &'a [TurnItem],
    from_order: usize,
    autonomous: bool,
    cwd: &'a str,
}

fn collect_items(slice: TurnSlice<'_>) -> Result<Vec<Item>> {
    let TurnSlice {
        request,
        input_key,
        input,
        messages,
        tools,
        refusals,
        approvals,
        unrecognized,
        notes,
        order,
        from_order,
        autonomous,
        cwd,
    } = slice;
    let mut items = Vec::new();
    if from_order == 0 && !autonomous {
        items.push(text_item(input_key, "input", Role::User, input)?);
    }
    for item in order.get(from_order..).unwrap_or(&[]) {
        match *item {
            TurnItem::Message { index } => {
                let message = messages
                    .get(index)
                    .ok_or_else(|| error("sealed message index differs"))?;
                if autonomous {
                    push_autonomous_message_items(&mut items, input_key, index, &message.text)?;
                } else {
                    items.push(text_item(
                        input_key,
                        &format!("message/{index}"),
                        Role::Assistant,
                        &message.text,
                    )?);
                }
            }
            TurnItem::Tool { index } => {
                let update = tools
                    .get(index)
                    .ok_or_else(|| error("sealed tool index differs"))?;
                items.push(Item {
                    vendor: vendor(EVENT, input_key, &format!("tool/{index}")),
                    role: Role::System,
                    bytes: serde_json::to_vec(update).map_err(error)?,
                    facts: tool_capture::acp::facts(update, request, cwd)?,
                    content: Content::Tool,
                });
            }
            TurnItem::Refusal { index } => {
                let reason = refusals
                    .get(index)
                    .ok_or_else(|| error("sealed refusal index differs"))?;
                items.push(permission_item(
                    input_key,
                    "refusal",
                    index,
                    reason,
                    Content::PermissionRefusal(reason.clone()),
                ));
            }
            TurnItem::Approval { index } => {
                let detail = approvals
                    .get(index)
                    .ok_or_else(|| error("sealed approval index differs"))?;
                items.push(permission_item(
                    input_key,
                    "approval",
                    index,
                    detail,
                    Content::PermissionApproval(detail.clone()),
                ));
            }
            TurnItem::Unrecognized { index } => {
                let update = unrecognized
                    .get(index)
                    .ok_or_else(|| error("sealed update index differs"))?;
                items.push(unrecognized_item(input_key, index, update)?);
            }
            TurnItem::Note { index } => {
                let note = notes
                    .get(index)
                    .ok_or_else(|| error("sealed note index differs"))?;
                items.push(note_item(input_key, index, note));
            }
        }
    }
    Ok(items)
}
fn vendor(prefix: &str, input_key: &str, label: &str) -> String {
    let key = se_types::hex_lower(&Sha256::digest(input_key.as_bytes()));
    format!("{prefix}acp/{key}/{label}")
}
fn text_item(input_key: &str, label: &str, role: Role, text: &str) -> Result<Item> {
    let bytes =
        serde_json::to_vec(&json!({"input":input_key,"item":label,"text":text})).map_err(error)?;
    Ok(Item {
        vendor: vendor("", input_key, label),
        role,
        bytes,
        facts: Vec::new(),
        content: Content::Text(text.into()),
    })
}

fn permission_item(input_key: &str, tag: &str, index: usize, text: &str, content: Content) -> Item {
    let key = se_types::hex_lower(&Sha256::digest(input_key.as_bytes()));
    Item {
        vendor: format!("{EVENT}{tag}/{key}/{index}"),
        role: Role::System,
        bytes: text.as_bytes().to_vec(),
        facts: Vec::new(),
        content,
    }
}

fn system_item(input_key: &str, label: &str, bytes: Vec<u8>, content: Content) -> Item {
    Item {
        vendor: vendor(EVENT, input_key, label),
        role: Role::System,
        bytes,
        facts: Vec::new(),
        content,
    }
}

fn unrecognized_item(input_key: &str, index: usize, update: &serde_json::Value) -> Result<Item> {
    let variant = update
        .get("sessionUpdate")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unnamed")
        .to_owned();
    let bytes = serde_json::to_vec(update).map_err(error)?;
    // Bounded for history. A larger update is not kept anywhere once
    // the turn ends, so the record says so and keeps its size and digest.
    let message = if bytes.len() <= UNRECOGNIZED_HISTORY_BYTES {
        json!({"interpreted": false, "update": update})
    } else {
        json!({
            "interpreted": false,
            "update_bytes": bytes.len(),
            "update_sha256": se_types::hex_lower(&Sha256::digest(&bytes)),
            "update_omitted": format!("larger than {UNRECOGNIZED_HISTORY_BYTES} bytes; its content was not saved and cannot be recovered"),
        })
    };
    Ok(system_item(
        input_key,
        &format!("unrecognized/{index}"),
        bytes,
        Content::Unrecognized {
            variant,
            message: serde_json::to_string(&message).map_err(error)?,
        },
    ))
}

fn push_autonomous_message_items(
    items: &mut Vec<Item>,
    input_key: &str,
    index: usize,
    raw: &str,
) -> Result<()> {
    let mut probe = Record::new("acp-autonomous-update", None);
    probe.position = Position {
        offset: u64::MAX,
        length: u64::MAX,
    };
    probe.message = Some(String::new());
    let overhead = serde_json::to_string(&probe).map_err(error)?.len();
    // Stay strictly within both Body::MAX_BYTES (1 MiB) and the host store
    // writer's 1 MiB materialized group_bytes batch ceiling (which includes
    // SessionTurn + CaptureProgress metadata alongside the body).
    let max_record = se_types::Body::MAX_BYTES.min(64 * 1024);
    let max_json_inner = max_record.saturating_sub(overhead);
    let chunk_limit = |prefix: &str| {
        let prefix_json_len: usize = prefix.chars().map(json_char_escaped_len).sum();
        max_json_inner.saturating_sub(prefix_json_len)
    };
    let mut part = 0usize;
    let mut limit = chunk_limit(AUTONOMOUS_PREFIX);
    let mut body = String::from(AUTONOMOUS_PREFIX);
    let mut used = 0usize;
    let mut chars = raw.chars().peekable();
    let mut utf8 = [0u8; 4];

    while let Some(raw_ch) = chars.next() {
        let ch = if raw_ch == '\r' {
            if chars.peek() == Some(&'\n') {
                let _ = chars.next();
            }
            '\n'
        } else {
            raw_ch
        };
        let sanitized = se_types::terminal::text(ch.encode_utf8(&mut utf8));
        let ch_json_len: usize = sanitized.chars().map(json_char_escaped_len).sum();
        if used > 0 && used + ch_json_len > limit {
            push_autonomous_chunk(items, input_key, index, part, body);
            part += 1;
            limit = chunk_limit(AUTONOMOUS_CONT_PREFIX);
            body = String::from(AUTONOMOUS_CONT_PREFIX);
            used = 0;
        }
        body.push_str(&sanitized);
        used += ch_json_len;
    }
    push_autonomous_chunk(items, input_key, index, part, body);
    Ok(())
}

fn push_autonomous_chunk(
    items: &mut Vec<Item>,
    input_key: &str,
    index: usize,
    part: usize,
    body: String,
) {
    let label = if part == 0 {
        format!("autonomous/{index}")
    } else {
        format!("autonomous/{index}/{part}")
    };
    items.push(system_item(
        input_key,
        &label,
        body.as_bytes().to_vec(),
        Content::AutonomousMessage(body),
    ));
}

fn json_char_escaped_len(ch: char) -> usize {
    match ch {
        '"' | '\\' | '\x08' | '\x0c' | '\n' | '\r' | '\t' => 2,
        c if (c as u32) < 0x20 => 6,
        c => c.len_utf8(),
    }
}

fn note_item(input_key: &str, index: usize, note: &TurnNote) -> Item {
    let (kind, prefix) = match note.kind {
        TurnNoteKind::HelperUpdate => ("acp-helper-update", "note"),
        TurnNoteKind::HelperTruncated => ("acp-helper-truncated", "note"),
        TurnNoteKind::EchoDivergence => ("acp-echo-divergence", "echo-divergence"),
        TurnNoteKind::AutonomousTruncated => ("acp-autonomous-truncated", "note"),
        TurnNoteKind::PromptError => ("acp-prompt-error", "prompt-error"),
    };
    system_item(
        input_key,
        &format!("{prefix}/{index}"),
        note.text.as_bytes().to_vec(),
        Content::Note {
            kind,
            message: note.text.clone(),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acp::{
        CapturedMessage,
        session::replay::{normalize_expected, same_history},
    };

    fn msg(role: &str, text: &str) -> CapturedMessage {
        CapturedMessage {
            role: role.into(),
            text: text.into(),
        }
    }

    #[test]
    fn autonomous_ansi_chunk_splits_never_break_escapes_across_offsets() -> Result<()> {
        let repeated = "\x1b[32mok \x1b[0m line\n".repeat(6_000);
        for pad in 0..12 {
            let mut raw = "p".repeat(pad);
            raw.push_str(&repeated);
            let mut items = Vec::new();
            push_autonomous_message_items(&mut items, "k-ansi", 0, &raw)?;
            assert!(items.len() >= 2, "pad={pad} should span multiple chunks");
            let mut expected_msgs = vec![msg("user", "init"), msg("assistant", "done")];
            for item in &items {
                let record_body = item.body(Position {
                    offset: 0,
                    length: 0,
                })?;
                assert!(
                    record_body.len() <= 64 * 1024,
                    "pad={pad} chunk exceeded 64 KiB ceiling"
                );
                let Content::AutonomousMessage(body) = &item.content else {
                    return Err(error("expected autonomous message item"));
                };
                let stripped = strip_autonomous_prefix(body)
                    .ok_or_else(|| error("missing autonomous prefix"))?;
                expected_msgs.push(msg("autonomous", stripped));
            }
            let expected = normalize_expected(expected_msgs);
            assert!(
                same_history(
                    &expected,
                    &[
                        msg("user", "init"),
                        msg("assistant", "done"),
                        msg("assistant", &raw),
                    ],
                ),
                "pad={pad} failed replay check"
            );
            assert!(
                !same_history(
                    &expected,
                    &[
                        msg("user", "init"),
                        msg("assistant", "done"),
                        msg("assistant", "forged"),
                    ],
                ),
                "pad={pad} accepted forged replay"
            );
        }
        Ok(())
    }

    #[test]
    fn autonomous_carriage_returns_normalize_before_sanitizing() -> Result<()> {
        let raw = "first\r\nsecond\rthird\x1b[31m!\x1b[0m\r\n";
        let mut items = Vec::new();
        push_autonomous_message_items(&mut items, "k-cr", 0, raw)?;
        let mut expected_msgs = vec![msg("user", "go"), msg("assistant", "ok")];
        for item in &items {
            let Content::AutonomousMessage(body) = &item.content else {
                return Err(error("expected autonomous message item"));
            };
            let stripped =
                strip_autonomous_prefix(body).ok_or_else(|| error("missing autonomous prefix"))?;
            assert!(
                !stripped.contains("\\r"),
                "captured chunk must not contain escaped CR: {stripped}"
            );
            expected_msgs.push(msg("autonomous", stripped));
        }
        let expected = normalize_expected(expected_msgs);
        assert!(same_history(
            &expected,
            &[
                msg("user", "go"),
                msg("assistant", "ok"),
                msg("assistant", raw),
            ],
        ));
        Ok(())
    }
}
