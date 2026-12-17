//! Strict LF-delimited JSONL framing for Pi's `pi --mode rpc` wire protocol.
//! Scans chunks in slices and stream-skips oversized non-control events using a
//! streaming top-level JSON tokenizer in O(1) memory (immune to key order and
//! nested `"type"` fields), while failing closed on oversized control frames.
use super::{auth_failure, failure};
use se_types::Result;
use serde_json::{Value, json};

const MAX_OUTBOUND_FRAME: usize = 1024 * 1024;
const MAX_RETAINED_BUF: usize = 1024 * 1024;
pub(super) const MAX_INBOUND_FRAME: usize = 8 * 1024 * 1024 + 64 * 1024;
pub(super) const MAX_REPLAY_FRAME: usize = 16 * 1024 * 1024;
const MAX_SKIPPED_FRAME: usize = 256 * 1024 * 1024;
const MAX_SCANNED_TOKEN: usize = 64;
const REQUEST_PREFIX: &str = "se-";

pub(super) enum Envelope {
    Response {
        id: u64,
        command: String,
        outcome: Result<Value>,
    },
    ExtensionUiRequest {
        id: String,
        method: String,
        payload: Value,
    },
    Event {
        kind: String,
        payload: Value,
    },
}

pub(super) enum FrameOutcome {
    Envelope(Envelope, usize),
    SkippedOversized,
}

pub(super) fn request_id(id: u64) -> String {
    format!("{REQUEST_PREFIX}{id}")
}

pub(super) fn is_pi_auth_error(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "no api key found",
        "no models available",
        "use /login",
        "invalid api key",
        "unauthorized",
        "authentication failed",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

pub fn prompt_frame_bytes(id: u64, text: &str) -> Result<u64> {
    encode(&json!({"id": request_id(id), "type": "prompt", "message": text}))
        .map(|bytes| bytes.len() as u64)
}

pub(super) fn encode(value: &Value) -> Result<Vec<u8>> {
    let mut bytes =
        serde_json::to_vec(value).map_err(|_| failure("Pi RPC request", "JSON encoding failed"))?;
    if bytes.len() >= MAX_OUTBOUND_FRAME {
        return Err(failure(
            "Pi RPC request",
            "one-MiB frame bound exceeded before write",
        ));
    }
    bytes.push(b'\n');
    Ok(bytes)
}

/// O(1)-memory streaming JSON tokenizer that reads ONLY top-level `"type"`
/// (depth 1) and `"message"."role"` (depth 2 under `"message"`), completely
/// ignoring nested `"type"` fields inside content arrays or string values.
#[derive(Default, Eq, PartialEq)]
enum ScanPhase {
    #[default]
    Pending,
    Active,
    Complete,
    Invalid,
}

#[derive(Default)]
enum StringState {
    #[default]
    Outside,
    Inside {
        escape: bool,
        buf: Option<String>,
        dirty: bool,
    },
}

#[derive(Default)]
struct LevelState {
    in_object: bool,
    expecting_key: bool,
    waiting_colon: bool,
    current_key: Option<String>,
}

#[derive(Default)]
struct TopLevelScanner {
    phase: ScanPhase,
    depth: usize,
    string: StringState,
    levels: [LevelState; 3],
    top_type: Option<String>,
    message_role: Option<String>,
}

impl TopLevelScanner {
    fn feed(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if self.phase == ScanPhase::Invalid {
                return;
            }
            if matches!(self.string, StringState::Inside { .. }) {
                self.feed_string_byte(b);
                continue;
            }
            if b.is_ascii_whitespace() {
                continue;
            }
            if self.phase == ScanPhase::Complete {
                self.phase = ScanPhase::Invalid;
                return;
            }
            if self.phase == ScanPhase::Pending {
                if b != b'{' {
                    self.phase = ScanPhase::Invalid;
                    return;
                }
                self.phase = ScanPhase::Active;
                self.depth = 1;
                self.levels[1].in_object = true;
                self.levels[1].expecting_key = true;
                continue;
            }
            self.feed_structural_byte(b);
        }
    }

    fn feed_string_byte(&mut self, b: u8) {
        let finished = match &mut self.string {
            StringState::Inside { escape, buf, dirty } => {
                if *escape {
                    *escape = false;
                    *dirty = true;
                    false
                } else if b == b'\\' {
                    *escape = true;
                    *dirty = true;
                    false
                } else if b == b'"' {
                    true
                } else {
                    if let Some(text) = buf.as_mut() {
                        if text.len() < MAX_SCANNED_TOKEN && b.is_ascii() {
                            text.push(b as char);
                        } else {
                            *dirty = true;
                        }
                    }
                    false
                }
            }
            StringState::Outside => false,
        };
        if finished {
            let prev = std::mem::take(&mut self.string);
            if let StringState::Inside { buf, dirty, .. } = prev {
                self.finish_string(buf.filter(|_| !dirty));
            }
        }
    }

    fn feed_structural_byte(&mut self, b: u8) {
        match b {
            b'"' => {
                let want = matches!(self.depth, 1 | 2)
                    && (self.levels[self.depth].expecting_key
                        || (!self.levels[self.depth].waiting_colon
                            && ((self.depth == 1
                                && self.levels[1].current_key.as_deref() == Some("type"))
                                || (self.depth == 2
                                    && self.levels[1].current_key.as_deref() == Some("message")
                                    && self.levels[2].current_key.as_deref() == Some("role")))));
                self.string = StringState::Inside {
                    escape: false,
                    buf: want.then(String::new),
                    dirty: false,
                };
            }
            b':' if self.depth <= 2 => self.levels[self.depth].waiting_colon = false,
            b',' if self.depth <= 2 => {
                let lvl = &mut self.levels[self.depth];
                lvl.current_key = None;
                lvl.waiting_colon = false;
                lvl.expecting_key = lvl.in_object;
            }
            b'{' | b'[' => {
                self.depth = self.depth.saturating_add(1);
                if self.depth <= 2 {
                    let is_obj = b == b'{';
                    self.levels[self.depth] = LevelState {
                        in_object: is_obj,
                        expecting_key: is_obj,
                        waiting_colon: false,
                        current_key: None,
                    };
                }
            }
            b'}' | b']' => {
                if self.depth == 0 || (self.depth == 1 && b != b'}') {
                    self.phase = ScanPhase::Invalid;
                    return;
                }
                if self.depth <= 2 {
                    self.levels[self.depth] = LevelState::default();
                }
                self.depth -= 1;
                if self.depth == 0 {
                    self.phase = ScanPhase::Complete;
                }
            }
            _ => {}
        }
    }

    fn finish_string(&mut self, value: Option<String>) {
        if self.depth == 1 {
            if self.levels[1].expecting_key {
                self.levels[1].current_key = value;
                self.levels[1].expecting_key = false;
                self.levels[1].waiting_colon = true;
            } else if self.levels[1].current_key.as_deref() == Some("type")
                && self.top_type.is_none()
            {
                self.top_type = value;
            }
        } else if self.depth == 2 {
            if self.levels[2].expecting_key {
                self.levels[2].current_key = value;
                self.levels[2].expecting_key = false;
                self.levels[2].waiting_colon = true;
            } else if self.levels[1].current_key.as_deref() == Some("message")
                && self.levels[2].current_key.as_deref() == Some("role")
                && self.message_role.is_none()
            {
                self.message_role = value;
            }
        }
    }

    fn is_skippable(&self) -> bool {
        if self.phase != ScanPhase::Complete
            || matches!(self.string, StringState::Inside { .. })
            || self.depth != 0
        {
            return false;
        }
        match self.top_type.as_deref() {
            Some(
                "agent_end"
                | "turn_end"
                | "message_update"
                | "tool_execution_update"
                | "tool_execution_end",
            ) => true,
            Some("message_end") => self.message_role.as_deref() == Some("toolResult"),
            _ => false,
        }
    }
}

enum FrameBuf {
    Collecting(Vec<u8>),
    Skipping {
        scanner: TopLevelScanner,
        total_bytes: usize,
        limit: usize,
    },
}

impl Default for FrameBuf {
    fn default() -> Self {
        Self::Collecting(Vec::new())
    }
}

#[derive(Default)]
pub(super) struct Frames(FrameBuf);

impl Frames {
    pub fn feed(&mut self, mut bytes: &[u8], max_frame: usize) -> Vec<Result<FrameOutcome>> {
        let mut result = Vec::new();
        while !bytes.is_empty() {
            let nl = bytes.iter().position(|&b| b == b'\n');
            let (seg, rest) = match nl {
                Some(idx) => (&bytes[..idx], &bytes[idx + 1..]),
                None => (bytes, &[][..]),
            };
            let has_nl = nl.is_some();
            bytes = rest;

            match &mut self.0 {
                FrameBuf::Collecting(buf) => {
                    if buf.len().saturating_add(seg.len()) > max_frame {
                        let mut scanner = TopLevelScanner::default();
                        scanner.feed(buf);
                        scanner.feed(seg);
                        let total_bytes = buf.len().saturating_add(seg.len());
                        self.0 = FrameBuf::Skipping {
                            scanner,
                            total_bytes,
                            limit: max_frame,
                        };
                        if total_bytes > MAX_SKIPPED_FRAME {
                            result.push(Err(oversized_error(max_frame)));
                            break;
                        }
                        if has_nl {
                            let outcome = self.finish_skipped();
                            let failed = outcome.is_err();
                            result.push(outcome);
                            if failed {
                                break;
                            }
                        }
                        continue;
                    }
                    buf.extend_from_slice(seg);
                    if has_nl {
                        let line = buf.strip_suffix(b"\r").unwrap_or(buf);
                        if line.iter().all(u8::is_ascii_whitespace) {
                            reset_buf(buf);
                            continue;
                        }
                        let decoded =
                            decode(line).map(|env| FrameOutcome::Envelope(env, line.len()));
                        reset_buf(buf);
                        let failed = decoded.is_err();
                        result.push(decoded);
                        if failed {
                            break;
                        }
                    }
                }
                FrameBuf::Skipping {
                    scanner,
                    total_bytes,
                    limit,
                } => {
                    scanner.feed(seg);
                    *total_bytes = total_bytes.saturating_add(seg.len());
                    let cap = *limit;
                    if *total_bytes > MAX_SKIPPED_FRAME {
                        result.push(Err(oversized_error(cap)));
                        break;
                    }
                    if has_nl {
                        let outcome = self.finish_skipped();
                        let failed = outcome.is_err();
                        result.push(outcome);
                        if failed {
                            break;
                        }
                    }
                }
            }
        }
        result
    }

    fn finish_skipped(&mut self) -> Result<FrameOutcome> {
        let prev = std::mem::replace(&mut self.0, FrameBuf::Collecting(Vec::new()));
        let FrameBuf::Skipping { scanner, limit, .. } = prev else {
            return Ok(FrameOutcome::SkippedOversized);
        };
        if scanner.is_skippable() {
            Ok(FrameOutcome::SkippedOversized)
        } else {
            Err(oversized_error(limit))
        }
    }

    pub fn eof(&self) -> Result<()> {
        match &self.0 {
            FrameBuf::Collecting(buf) if buf.iter().all(u8::is_ascii_whitespace) => Ok(()),
            FrameBuf::Collecting(_) | FrameBuf::Skipping { .. } => {
                Err(failure("Pi RPC stream", "EOF inside a protocol frame"))
            }
        }
    }
}

fn reset_buf(buf: &mut Vec<u8>) {
    if buf.capacity() > MAX_RETAINED_BUF {
        *buf = Vec::new();
    } else {
        buf.clear();
    }
}

fn oversized_error(max_frame: usize) -> se_types::SeError {
    if max_frame >= MAX_REPLAY_FRAME {
        let mut err = failure(
            "Pi resume",
            "Pi session history exceeded the 16 MiB resume limit; omit --resume to start a fresh conversation",
        );
        err.body = err.body.with_remedy(se_types::Remedy {
            text: "Start a fresh conversation without `--resume` (`se launch <agent>`).".into(),
            command: Some(se_types::Cmd::Manual),
        });
        return err;
    }
    failure(
        "Pi RPC frame",
        format!("{max_frame}-byte frame bound exceeded; incomplete frame not accepted"),
    )
}

fn bounded_str<'a>(
    obj: &'a serde_json::Map<String, Value>,
    key: &str,
    max: usize,
    subject: &str,
) -> Result<&'a str> {
    obj.get(key)
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty() && v.len() <= max)
        .ok_or_else(|| failure(subject, format!("bounded {key} required")))
}

fn decode(bytes: &[u8]) -> Result<Envelope> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|_| failure("Pi RPC frame", "invalid UTF-8 or JSON on stdout"))?;
    let object = value
        .as_object()
        .ok_or_else(|| failure("Pi RPC envelope", "one JSON object required"))?;
    let kind = bounded_str(object, "type", 128, "Pi RPC envelope")?.to_owned();
    match kind.as_str() {
        "response" => {
            let raw_id = bounded_str(object, "id", 128, "Pi RPC response")?;
            let id = raw_id
                .strip_prefix(REQUEST_PREFIX)
                .and_then(|n| n.parse::<u64>().ok())
                .ok_or_else(|| failure("Pi RPC response", "unrecognized request identity"))?;
            let command = bounded_str(object, "command", 128, "Pi RPC response")?.to_owned();
            let success = object
                .get("success")
                .and_then(Value::as_bool)
                .ok_or_else(|| failure("Pi RPC response", "boolean success field required"))?;
            let outcome = if success {
                Ok(object.get("data").cloned().unwrap_or(Value::Null))
            } else {
                let raw_err = object
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("command failed");
                let msg = format!(
                    "{command} failed: {}",
                    crate::acp::sanitize_summary(raw_err)
                );
                Err(if is_pi_auth_error(raw_err) {
                    auth_failure("Pi RPC operation", msg)
                } else {
                    failure("Pi RPC operation", msg)
                })
            };
            Ok(Envelope::Response {
                id,
                command,
                outcome,
            })
        }
        "extension_ui_request" => {
            let id = bounded_str(object, "id", 512, "Pi RPC UI request")?.to_owned();
            let method = bounded_str(object, "method", 128, "Pi RPC UI request")?.to_owned();
            Ok(Envelope::ExtensionUiRequest {
                id,
                method,
                payload: value,
            })
        }
        _ => Ok(Envelope::Event {
            kind,
            payload: value,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_trailing_garbage_or_mismatched_brace_is_not_skipped() {
        let mut frames = Frames::default();
        let pad = "a".repeat(256);
        let trailing = format!(r#"{{"type":"tool_execution_update","x":"{pad}"}} trailing"#) + "\n";
        let out = frames.feed(trailing.as_bytes(), 64);
        assert!(matches!(out.as_slice(), [Err(_)]));

        let mut frames = Frames::default();
        let valid = format!(r#"{{"type":"tool_execution_update","x":"{pad}"}}   "#) + "\n";
        let out = frames.feed(valid.as_bytes(), 64);
        assert!(matches!(
            out.as_slice(),
            [Ok(FrameOutcome::SkippedOversized)]
        ));
    }
}
