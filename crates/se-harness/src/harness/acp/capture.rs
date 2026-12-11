//! A sealed turn is still retained until its canonical messages are read back.
use super::*;
use crate::acp::{CompletedTurn, TurnItem};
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
    /// A session update this client does not interpret, kept by variant name.
    Unrecognized { variant: String, message: String },
}
/// The largest unrecognised update copied into history. A larger one records
/// only its size and digest.
const UNRECOGNIZED_HISTORY_BYTES: usize = 65536;
impl Item {
    pub fn body(&self, position: Position) -> Result<Body> {
        let (kind, subtype, message) = match &self.content {
            Content::Text(text) if self.role != Role::System => return Body::new(text.clone()),
            Content::Text(text) => ("acp-interrupted-prefix", None, Some(text)),
            Content::Tool => ("acp-tool-update", None, None),
            Content::Unrecognized { variant, message } => (
                "acp-unrecognized-update",
                Some(variant.as_str()),
                Some(message),
            ),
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
    pub fn acknowledge(&self, request: u64, end: u64) -> Result<()> {
        self.session.acknowledge(request)?;
        self.capture_offset.store(end, Ordering::Release);
        Ok(())
    }
    pub fn items(&self, request: u64) -> Result<Vec<Item>> {
        let turn = self.session.completed(request)?;
        let mut items = vec![text(&turn, "input", Role::User, &turn.input)?];
        for item in &turn.order {
            match *item {
                TurnItem::Message { index } => {
                    let message = turn
                        .messages
                        .get(index)
                        .ok_or_else(|| error("sealed message index differs"))?;
                    items.push(text(
                        &turn,
                        &format!("message/{index}"),
                        Role::Assistant,
                        &message.text,
                    )?);
                }
                TurnItem::Tool { index } => {
                    let update = turn
                        .tools
                        .get(index)
                        .ok_or_else(|| error("sealed tool index differs"))?;
                    items.push(Item {
                        vendor: vendor(EVENT, &turn.input_key, &format!("tool/{index}")),
                        role: Role::System,
                        bytes: serde_json::to_vec(update).map_err(error)?,
                        facts: tool_capture::acp::facts(update, turn.request, &self.cwd)?,
                        content: Content::Tool,
                    });
                }
                TurnItem::Unrecognized { index } => {
                    let update = turn
                        .unrecognized
                        .get(index)
                        .ok_or_else(|| error("sealed update index differs"))?;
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
                    items.push(Item {
                        vendor: vendor(EVENT, &turn.input_key, &format!("unrecognized/{index}")),
                        role: Role::System,
                        bytes,
                        facts: Vec::new(),
                        content: Content::Unrecognized {
                            variant,
                            message: serde_json::to_string(&message).map_err(error)?,
                        },
                    });
                }
            }
        }
        Ok(items)
    }
}
fn vendor(prefix: &str, input_key: &str, label: &str) -> String {
    let key = se_types::hex_lower(&Sha256::digest(input_key.as_bytes()));
    format!("{prefix}acp/{key}/{label}")
}
fn text(turn: &CompletedTurn, label: &str, role: Role, text: &str) -> Result<Item> {
    let bytes = serde_json::to_vec(&json!({"input":turn.input_key,"item":label,"text":text}))
        .map_err(error)?;
    Ok(Item {
        vendor: vendor("", &turn.input_key, label),
        role,
        bytes,
        facts: Vec::new(),
        content: Content::Text(text.into()),
    })
}
