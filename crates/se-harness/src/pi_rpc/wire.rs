//! Strict LF-delimited JSONL framing for Pi's `pi --mode rpc` wire protocol.
use super::{auth_failure, failure};
use se_types::Result;
use serde_json::{Value, json};

pub(super) const MAX_FRAME: usize = 1024 * 1024;
pub(super) const MAX_REPLAY_FRAME: usize = 16 * 1024 * 1024;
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

#[derive(Default)]
pub(super) struct Frames(Vec<u8>);

impl Frames {
    pub fn feed(&mut self, bytes: &[u8], max_frame: usize) -> Vec<Result<(Envelope, usize)>> {
        let mut result = Vec::new();
        for &byte in bytes {
            if byte == b'\n' {
                let line = self.0.strip_suffix(b"\r").unwrap_or(&self.0);
                if line.iter().all(u8::is_ascii_whitespace) {
                    self.0.clear();
                    continue;
                }
                let decoded = decode(line).map(|env| (env, line.len()));
                self.0.clear();
                let failed = decoded.is_err();
                result.push(decoded);
                if failed {
                    break;
                }
            } else {
                if self.0.len() >= max_frame {
                    result.push(Err(failure(
                        "Pi RPC frame",
                        format!(
                            "{max_frame}-byte frame bound exceeded; incomplete frame not accepted"
                        ),
                    )));
                    break;
                }
                self.0.push(byte);
            }
        }
        result
    }

    pub fn eof(&self) -> Result<()> {
        if self.0.iter().all(u8::is_ascii_whitespace) {
            Ok(())
        } else {
            Err(failure("Pi RPC stream", "EOF inside a protocol frame"))
        }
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
