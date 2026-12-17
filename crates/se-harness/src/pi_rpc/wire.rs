//! Strict LF-delimited JSONL framing for Pi's `pi --mode rpc` wire protocol.
//! Scans chunks in slices and stream-skips oversized non-control events
//! (`agent_end`, `turn_end`, `message_update`, `tool_execution_update`,
//! `tool_execution_end`, and `toolResult` `message_end`) in O(1) memory while
//! failing closed on oversized control frames.
use super::{auth_failure, failure};
use se_types::Result;
use serde_json::{Value, json};

pub(super) const MAX_FRAME: usize = 1024 * 1024;
pub(super) const MAX_REPLAY_FRAME: usize = 16 * 1024 * 1024;
const MAX_SKIPPED_FRAME: usize = 256 * 1024 * 1024;
const SKIP_WINDOW_BYTES: usize = 2048;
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
    if bytes.len() >= MAX_FRAME {
        return Err(failure(
            "Pi RPC request",
            "one-MiB frame bound exceeded before write",
        ));
    }
    bytes.push(b'\n');
    Ok(bytes)
}

enum FrameBuf {
    Collecting(Vec<u8>),
    Skipping {
        prefix: Vec<u8>,
        suffix: Vec<u8>,
        total_bytes: usize,
        limit: usize,
    },
}

impl Default for FrameBuf {
    fn default() -> Self {
        Self::Collecting(Vec::new())
    }
}

fn push_suffix(suffix: &mut Vec<u8>, chunk: &[u8]) {
    if chunk.len() >= SKIP_WINDOW_BYTES {
        suffix.clear();
        suffix.extend_from_slice(&chunk[chunk.len() - SKIP_WINDOW_BYTES..]);
        return;
    }
    let overflow = suffix
        .len()
        .saturating_add(chunk.len())
        .saturating_sub(SKIP_WINDOW_BYTES);
    if overflow > 0 {
        suffix.drain(..overflow);
    }
    suffix.extend_from_slice(chunk);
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
                        let mut prefix = Vec::with_capacity(SKIP_WINDOW_BYTES);
                        let take_buf = buf.len().min(SKIP_WINDOW_BYTES);
                        prefix.extend_from_slice(&buf[..take_buf]);
                        let rem = SKIP_WINDOW_BYTES.saturating_sub(prefix.len());
                        prefix.extend_from_slice(&seg[..seg.len().min(rem)]);
                        let mut suffix = Vec::with_capacity(SKIP_WINDOW_BYTES);
                        push_suffix(&mut suffix, buf);
                        push_suffix(&mut suffix, seg);
                        let total_bytes = buf.len().saturating_add(seg.len());
                        self.0 = FrameBuf::Skipping {
                            prefix,
                            suffix,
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
                            buf.clear();
                            continue;
                        }
                        let decoded =
                            decode(line).map(|env| FrameOutcome::Envelope(env, line.len()));
                        buf.clear();
                        let failed = decoded.is_err();
                        result.push(decoded);
                        if failed {
                            break;
                        }
                    }
                }
                FrameBuf::Skipping {
                    prefix,
                    suffix,
                    total_bytes,
                    limit,
                } => {
                    let rem = SKIP_WINDOW_BYTES.saturating_sub(prefix.len());
                    if rem > 0 {
                        prefix.extend_from_slice(&seg[..seg.len().min(rem)]);
                    }
                    push_suffix(suffix, seg);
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
        let FrameBuf::Skipping {
            prefix,
            suffix,
            limit,
            ..
        } = prev
        else {
            return Ok(FrameOutcome::SkippedOversized);
        };
        if is_skippable_oversized_frame(&prefix, &suffix) {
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

fn extract_json_str_field<'a>(window: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let start = window.rfind(&needle)? + needle.len();
    let rest = window[start..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    let value = &rest[..end];
    (!value.contains('\\')).then_some(value)
}

fn is_skippable_oversized_frame(prefix: &[u8], suffix: &[u8]) -> bool {
    let head = String::from_utf8_lossy(prefix);
    let tail = String::from_utf8_lossy(suffix);
    if !head.trim_start().starts_with('{') {
        return false;
    }
    // Never skip control frames (responses, extension UI requests, settlement).
    let head_type = extract_json_str_field(&head, "type");
    let tail_type = extract_json_str_field(&tail, "type");
    for kind in [head_type, tail_type].into_iter().flatten() {
        if matches!(kind, "response" | "extension_ui_request" | "agent_settled") {
            return false;
        }
    }
    let kind = head_type.or(tail_type);
    match kind {
        Some(
            "agent_end"
            | "turn_end"
            | "message_update"
            | "tool_execution_update"
            | "tool_execution_end",
        ) => true,
        Some("message_end") => {
            extract_json_str_field(&head, "role") == Some("toolResult")
                || extract_json_str_field(&tail, "role") == Some("toolResult")
        }
        _ => false,
    }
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
