//! Bounded newline framing and unambiguous JSON-RPC envelopes.
use super::failure;
use se_core::ops::continuity::{EARLIER, quoted_in};
use se_types::Result;
use serde_json::Value;
use std::borrow::Cow;

pub(super) use crate::stdio_transport::rpc::MAX_FRAME;
/// The largest frame accepted from an agent. One edit of a large file can
/// carry its old and new text twice over, so this matches the eight-MiB turn
/// bound plus envelope room; a longer line fails the connection, never cut.
pub(super) const MAX_INBOUND_FRAME: usize = 8 * 1024 * 1024 + 64 * 1024;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RpcErrorMeta {
    pub category: crate::harness::failure_class::FailureCategory,
    pub retry_after_secs: Option<u64>,
    pub reset_at: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct PromptErrorState {
    pub request: u64,
    pub input_key: String,
    pub category: String,
    pub retry_after_secs: Option<u64>,
    pub reset_at: Option<String>,
    pub error: se_types::ErrorBody,
}

impl PromptErrorState {
    pub(crate) fn from_rpc(
        request: u64,
        input_key: String,
        mut err: se_types::SeError,
        auth_remedy: Option<&'static str>,
        meta: Option<RpcErrorMeta>,
    ) -> Self {
        if is_auth_failure(&err)
            && let Some(text) = auth_remedy
        {
            err.body = err.body.with_remedy(se_types::Remedy {
                text: text.into(),
                command: Some(se_types::Cmd::Manual),
            });
        }
        let meta = meta.unwrap_or_default();
        let cat = if matches!(
            meta.category,
            crate::harness::failure_class::FailureCategory::General
                | crate::harness::failure_class::FailureCategory::ProtocolError
        ) {
            crate::harness::failure_class::classify_error_body(&err.body)
        } else {
            meta.category
        };
        Self {
            request,
            input_key,
            category: cat.activity_label().to_owned(),
            retry_after_secs: meta.retry_after_secs,
            reset_at: meta.reset_at,
            error: err.body,
        }
    }

    pub fn diagnostic_summary(&self) -> String {
        let remedy = self
            .error
            .remedy(&se_types::RenderCx::default())
            .ok()
            .filter(|r| !r.text.is_empty())
            .map(|r| format!(" — {}", r.text))
            .unwrap_or_default();
        format!(
            "{}{remedy}",
            se_types::terminal::line(&self.error.message())
        )
    }
}

pub(super) enum Envelope {
    Response {
        id: u64,
        outcome: Result<Value>,
        error_meta: Option<RpcErrorMeta>,
    },
    Request {
        id: Value,
        method: String,
        params: Value,
    },
    Update(Value),
    OtherNotification,
}

#[derive(Default)]
pub struct Frames(Vec<u8>);
impl Frames {
    // Preserve completed frames even when the same read ends with invalid output.
    pub(super) fn feed(&mut self, mut bytes: &[u8]) -> Vec<Result<(Envelope, usize)>> {
        let mut result = Vec::new();
        loop {
            let end = bytes.iter().position(|byte| *byte == b'\n');
            let (line, rest) = bytes.split_at(end.unwrap_or(bytes.len()));
            if self.0.len().saturating_add(line.len()) > MAX_INBOUND_FRAME {
                result.push(Err(failure(
                    "ACP frame",
                    format!("{MAX_INBOUND_FRAME}-byte frame bound exceeded; incomplete frame not accepted"),
                )));
                break;
            }
            self.0.extend_from_slice(line);
            // Without its newline, the frame continues in a later read.
            let Some(rest) = rest.get(1..) else { break };
            bytes = rest;
            // A blank line carries no frame; agents may separate frames with one.
            let decoded = (!self.0.iter().all(u8::is_ascii_whitespace))
                .then(|| decode(&self.0).map(|envelope| (envelope, self.0.len())));
            crate::stdio_transport::rpc::reset_buf(&mut self.0);
            if let Some(decoded) = decoded {
                let failed = decoded.is_err();
                result.push(decoded);
                if failed {
                    break;
                }
            }
        }
        result
    }
    pub fn eof(&self) -> Result<()> {
        if self.0.iter().all(u8::is_ascii_whitespace) {
            Ok(())
        } else {
            Err(failure("ACP stream", "EOF inside a protocol frame"))
        }
    }
}

pub(super) fn encode(value: &Value) -> Result<Vec<u8>> {
    crate::stdio_transport::rpc::encode(value, "ACP request")
}

fn decode(bytes: &[u8]) -> Result<Envelope> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| {
        failure(
            "ACP frame",
            "invalid UTF-8 or JSON; stdout must contain protocol only",
        )
    })?;
    let object = value
        .as_object()
        .ok_or_else(|| failure("ACP envelope", "one object required"))?;
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(failure("ACP envelope", "JSON-RPC version differs"));
    }
    // `"error": null` is an absent error, as some agents send it on success.
    let error = object.get("error").filter(|error| !error.is_null());
    if let Some(method) = object.get("method") {
        let method = method
            .as_str()
            .filter(|v| !v.is_empty() && v.len() <= 256)
            .ok_or_else(|| failure("ACP method", "bounded method name required"))?;
        if object.contains_key("result") || error.is_some() {
            return Err(failure(
                "ACP envelope",
                "request and response fields overlap",
            ));
        }
        let params = object.get("params").cloned().unwrap_or(Value::Null);
        if let Some(id) = object.get("id") {
            if !(id.as_str().is_some_and(|v| !v.is_empty() && v.len() <= 512)
                || id.is_i64()
                || id.is_u64())
            {
                return Err(failure(
                    "ACP request",
                    "string or numeric request identity required",
                ));
            }
            return Ok(Envelope::Request {
                id: id.clone(),
                method: method.into(),
                params,
            });
        }
        return Ok(if method == "session/update" {
            Envelope::Update(params)
        } else {
            Envelope::OtherNotification
        });
    }
    let id = object
        .get("id")
        .and_then(Value::as_u64)
        .ok_or_else(|| failure("ACP response", "original numeric request identity required"))?;
    let (outcome, error_meta) = match (object.get("result"), error) {
        (Some(result), None) => (Ok(result.clone()), None),
        (None, Some(error)) => {
            let code = error
                .get("code")
                .and_then(Value::as_i64)
                .ok_or_else(|| failure("ACP response", "error code absent"))?;
            let (err, meta) = protocol_error(code, error);
            (Err(err), Some(meta))
        }
        _ => {
            return Err(failure(
                "ACP response",
                "exactly one result or error required",
            ));
        }
    };
    Ok(Envelope::Response {
        id,
        outcome,
        error_meta,
    })
}

pub(super) const AUTH_REQUIRED_CODE: i64 = -32000;
pub(super) const METHOD_NOT_FOUND_CODE: i64 = -32601;

pub(crate) fn is_auth_failure(err: &se_types::SeError) -> bool {
    err.body.message().starts_with("Cannot read ACP operation:")
        && err
            .body
            .message()
            .contains(crate::harness::failure_class::FailureCategory::Authentication.summary())
}

pub(super) fn is_auth_required_error(err: &se_types::SeError) -> bool {
    is_protocol_error(err, AUTH_REQUIRED_CODE) && is_auth_failure(err)
}

pub(super) fn is_protocol_error(err: &se_types::SeError, code: i64) -> bool {
    err.body
        .message()
        .contains(&format!("agent returned protocol error {code};"))
}

const MAX_RETRY_AFTER_SECS: u64 = 30 * 86_400;

fn protocol_error(code: i64, error: &Value) -> (se_types::SeError, RpcErrorMeta) {
    // An agent can echo credentials from a rejected MCP request in its
    // message/data. Classify into a fixed category and extract only validated
    // numeric/timestamp limit timing; never copy raw text.
    let mut category = crate::harness::failure_class::classify_rpc_error(
        code,
        error.get("message").and_then(Value::as_str),
        error.get("data"),
    );
    if code == AUTH_REQUIRED_CODE
        && category == crate::harness::failure_class::FailureCategory::General
    {
        category = crate::harness::failure_class::FailureCategory::Authentication;
    }
    let (retry_after_secs, reset_at) = extract_limit_timing(error);
    let timing = format_timing_note(retry_after_secs, reset_at.as_deref());
    let summary = category.summary();
    let mut err = failure(
        "ACP operation",
        format!(
            "{summary}{timing} (agent returned protocol error {code}; original request is not replayed)"
        ),
    );
    err.body = err.body.with_remedy(se_types::Remedy {
        text: category.next_step("ACP"),
        command: Some(se_types::Cmd::Manual),
    });
    (
        err,
        RpcErrorMeta {
            category,
            retry_after_secs,
            reset_at,
        },
    )
}

pub(crate) fn format_timing_note(retry_after_secs: Option<u64>, reset_at: Option<&str>) -> String {
    match (retry_after_secs, reset_at) {
        (Some(s), Some(r)) => format!(" (retry after {s}s; resets at {r})"),
        (Some(s), None) => format!(" (retry after {s}s)"),
        (None, Some(r)) => format!(" (resets at {r})"),
        (None, None) => String::new(),
    }
}

fn extract_limit_timing(error: &Value) -> (Option<u64>, Option<String>) {
    let data = error.get("data");
    let (mut retry, mut reset) = (None, None);
    for map in [data, data.and_then(|d| d.get("error"))]
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
    {
        for (k, v) in map {
            if retry.is_none() {
                retry = match k.as_str() {
                    "retry_after"
                    | "retryAfter"
                    | "retry_after_seconds"
                    | "retryAfterSeconds"
                    | "retry-after"
                    | "retry_after_s" => parse_dur(v, false),
                    "retry_after_ms" | "retryAfterMs" | "retryAfterMillis" => parse_dur(v, true),
                    _ => None,
                };
            }
            if reset.is_none()
                && matches!(
                    k.as_str(),
                    "reset_at"
                        | "resetAt"
                        | "resets_at"
                        | "resetsAt"
                        | "retry_at"
                        | "retryAt"
                        | "rate_limit_reset"
                )
            {
                reset = parse_reset(v);
            }
        }
    }
    if retry.is_none() {
        retry = [error.get("message"), data.and_then(|d| d.get("message"))]
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .find_map(parse_retry_from_message);
    }
    (retry, reset)
}

fn parse_dur(v: &Value, is_ms: bool) -> Option<u64> {
    let raw = if let Some(n) = v.as_u64() {
        n
    } else if let Some(f) = v.as_f64().filter(|f| f.is_finite() && *f >= 0.0) {
        f.ceil() as u64
    } else {
        let s = v.as_str()?.trim();
        if let Some(ms) = s.strip_suffix("ms") {
            return ms
                .trim()
                .parse::<u64>()
                .ok()
                .map(|n| n.div_ceil(1000).min(MAX_RETRY_AFTER_SECS));
        }
        s.strip_suffix('s')
            .unwrap_or(s)
            .trim()
            .parse::<u64>()
            .ok()?
    };
    Some((if is_ms { raw.div_ceil(1000) } else { raw }).min(MAX_RETRY_AFTER_SECS))
}

fn parse_reset(v: &Value) -> Option<String> {
    if let Some(s) = v.as_str().map(str::trim) {
        return is_valid_rfc3339(s).then(|| s.to_owned());
    }
    let n = v.as_u64()?;
    let micros = match n {
        1_577_836_800..=4_102_444_800 => i64::try_from(n.checked_mul(1_000_000)?).ok()?,
        1_577_836_800_000..=4_102_444_800_000 => i64::try_from(n.checked_mul(1_000)?).ok()?,
        _ => return None,
    };
    se_types::format_timestamp(micros).ok()
}

fn is_valid_rfc3339(s: &str) -> bool {
    let b = s.as_bytes();
    if !(20..=35).contains(&b.len()) || !b.is_ascii() {
        return false;
    }
    let tpl = b"DDDD-DD-DDTDD:DD:DD";
    if !b[..19].iter().zip(tpl).all(|(&c, &t)| match t {
        b'D' => c.is_ascii_digit(),
        b'T' => matches!(c, b'T' | b't'),
        x => c == x,
    }) {
        return false;
    }
    let ok = [
        (5, 1, 12),
        (8, 1, 31),
        (11, 0, 23),
        (14, 0, 59),
        (17, 0, 60),
    ]
    .iter()
    .all(|&(i, lo, hi)| {
        s.get(i..i + 2)
            .and_then(|p| p.parse::<u8>().ok())
            .is_some_and(|v| (lo..=hi).contains(&v))
    });
    if !ok {
        return false;
    }
    let mut i = 19;
    if b.get(i) == Some(&b'.') {
        let start = i + 1;
        i = start + b[start..].iter().take_while(|c| c.is_ascii_digit()).count();
        if i == start || i - start > 9 {
            return false;
        }
    }
    matches!(b.get(i..), Some([b'Z' | b'z']))
        || matches!(b.get(i..), Some([b'+' | b'-', h1, h2, b':', m1, m2]) if [h1, h2, m1, m2].iter().all(|c| c.is_ascii_digit()))
}

fn parse_retry_from_message(text: &str) -> Option<u64> {
    let mut end = text.len().min(512);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let lower = text[..end].to_ascii_lowercase();
    for pat in [
        "retry after ",
        "retry-after:",
        "retry-after ",
        "retry_after=",
        "retry_after:",
        "retry in ",
        "try again in ",
        "wait ",
    ] {
        let Some(pos) = lower.find(pat) else { continue };
        let rest = lower[pos + pat.len()..].trim_start();
        let n_len = rest.bytes().take_while(u8::is_ascii_digit).count();
        let Ok(n) = rest[..n_len].parse::<u64>() else {
            continue;
        };
        let u = rest[n_len..].trim_start();
        let secs = if u.starts_with("ms") || u.starts_with("millis") {
            n.div_ceil(1000)
        } else if u.starts_with("min")
            || u.strip_prefix('m')
                .is_some_and(|r| r.is_empty() || !r.as_bytes()[0].is_ascii_alphabetic())
        {
            n.saturating_mul(60)
        } else {
            n
        };
        return Some(secs.min(MAX_RETRY_AFTER_SECS));
    }
    None
}

pub(super) fn format_helper_note(
    helper_id: &str,
    kind: &str,
    update: &Value,
    max: usize,
) -> String {
    let head = format!(
        "[helper:{}] {}",
        se_types::terminal::line(helper_id),
        se_types::terminal::line(kind)
    );
    let detail = match kind {
        "agent_message_chunk" | "user_message_chunk" | "agent_thought_chunk" => update
            .pointer("/content/text")
            .and_then(Value::as_str)
            .map(str::to_owned),
        "tool_call" | "tool_call_update" => {
            let id = update
                .get("toolCallId")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let status = update.get("status").and_then(Value::as_str).unwrap_or("");
            let label = update
                .get("title")
                .or_else(|| update.get("kind"))
                .and_then(Value::as_str)
                .unwrap_or("");
            Some(
                format!("tool={id} status={status} {label}")
                    .trim()
                    .to_owned(),
            )
        }
        _ => serde_json::to_string(update).ok(),
    };
    let raw = match detail.filter(|d| !d.is_empty()) {
        Some(d) => format!("{head}: {d}"),
        None => head,
    };
    se_types::terminal::preview_line(&raw, max, "...")
}

#[derive(Default)]
pub(super) enum EchoState {
    #[default]
    None,
    Matching(usize),
    Diverged {
        preview: String,
        total: usize,
        last_was_cr: bool,
    },
}
impl EchoState {
    pub(super) fn observe(&mut self, input: &str, chunk: &str) {
        if chunk.is_empty() {
            return;
        }
        let prefix = match self {
            Self::None if input.starts_with(chunk) => return *self = Self::Matching(chunk.len()),
            Self::Matching(m) if input.get(*m..).is_some_and(|r| r.starts_with(chunk)) => {
                return *m += chunk.len();
            }
            Self::Diverged {
                preview,
                total,
                last_was_cr,
            } => {
                *total = total.saturating_add(chunk.len());
                let effective = if *last_was_cr {
                    chunk.strip_prefix('\n').unwrap_or(chunk)
                } else {
                    chunk
                };
                *last_was_cr = chunk.ends_with('\r');
                if !effective.is_empty() && preview.len() < 1024 {
                    let normalized = super::session::replay::normalize_newlines(effective);
                    *preview = se_types::terminal::preview_line(
                        &format!("{preview}{normalized}"),
                        1024,
                        "...",
                    );
                }
                return;
            }
            Self::Matching(m) => input.get(..*m).unwrap_or_default(),
            Self::None => "",
        };
        let combined = format!("{prefix}{chunk}");
        let normalized = super::session::replay::normalize_newlines(&combined);
        *self = Self::Diverged {
            preview: se_types::terminal::preview_line(&normalized, 1024, "..."),
            total: combined.len(),
            last_was_cr: chunk.ends_with('\r'),
        };
    }
    pub(super) fn divergence_note(&self, input: &str) -> Option<super::turn::TurnNote> {
        let text = match self {
            Self::None => return None,
            Self::Matching(n) if *n == input.len() => return None,
            Self::Matching(n) => {
                let echoed = prefix_to_save(input, *n);
                let normalized = super::session::replay::normalize_newlines(&echoed);
                format!(
                    "Agent echoed a partial prompt ({n} of {} bytes); original input preserved: {}",
                    input.len(),
                    se_types::terminal::preview_line(&normalized, 1024, "...")
                )
            }
            Self::Diverged { preview, total, .. } => match preview_to_save(input, preview) {
                Some(echoed) => format!(
                    "Agent echoed a modified prompt ({total} bytes); original input preserved: {echoed}"
                ),
                // Worded so that resume never takes it for what was echoed.
                None => {
                    format!("Agent echoed a modified prompt ({total} bytes); {ECHO_WITHHELD}")
                }
            },
        };
        Some(super::turn::TurnNote {
            kind: super::turn::TurnNoteKind::EchoDivergence,
            text,
        })
    }
    pub(super) fn snapshot(&self, input: &str) -> String {
        match self {
            Self::None => String::new(),
            Self::Matching(n) => prefix_to_save(input, *n).into_owned(),
            Self::Diverged { preview, .. } => preview_to_save(input, preview)
                .map_or_else(|| ECHO_WITHHELD.into(), Cow::into_owned),
        }
    }
}

/// The first `length` bytes of `input`, without what they hold of the earlier
/// conversation a launch quotes, as the input itself is saved.
fn prefix_to_save(input: &str, length: usize) -> Cow<'_, str> {
    let echo = input.get(..length).unwrap_or_default();
    match quoted_in(input).filter(|quote| quote.start < length) {
        Some(quote) => {
            let before = input.get(..quote.start).unwrap_or_default();
            let after = input.get(quote.end..length).unwrap_or_default();
            Cow::Owned([before, after].concat())
        }
        None => Cow::Borrowed(echo),
    }
}

const ECHO_WITHHELD: &str =
    "its text is not saved: it may repeat an earlier conversation in other words";

/// The same for the one-line `preview` of an echo that is not the input's own
/// text. The quote is certain there only in its own place and unchanged. `None`
/// when what comes before it differs, for the quote may then be anywhere; when
/// the quote itself was cut or reworded, nothing after its start is kept.
fn preview_to_save<'a>(input: &str, preview: &'a str) -> Option<Cow<'a, str>> {
    let input = super::session::replay::normalize_newlines(input);
    let Some(quote) = quoted_in(&input) else {
        return Some(Cow::Borrowed(preview));
    };
    let shown = |part| se_types::terminal::line(input.get(part).unwrap_or_default());
    let before = shown(0..quote.start);
    let rest = preview.strip_prefix(&*before)?;
    let after = rest.strip_prefix(&*shown(quote.clone()));
    let after = after.unwrap_or_default();
    // The task may hold the same words; past it they open another copy.
    let task = shown(quote.end..input.len());
    let own = if after.starts_with(&*task) {
        task.len()
    } else {
        0
    };
    let copy = after.get(own..).and_then(|more| more.find(EARLIER));
    let after = after.get(..copy.map_or(after.len(), |at| own + at));
    Some(Cow::Owned([&*before, after.unwrap_or_default()].concat()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use se_core::ops::continuity::EARLIER_END;

    /// Feeds one notification padded to `len` bytes, in reads of 64 KiB.
    fn feed_line(frames: &mut Frames, len: usize) -> Vec<Result<(Envelope, usize)>> {
        let mut bytes = br#"{"jsonrpc":"2.0","method":"x"}"#.to_vec();
        bytes.resize(len, b' ');
        bytes.push(b'\n');
        bytes
            .chunks(64 * 1024)
            .flat_map(|read| frames.feed(read))
            .collect()
    }

    #[test]
    fn the_inbound_bound_is_exact_and_a_large_frame_buffer_is_released() {
        let mut frames = Frames::default();
        let accepted = feed_line(&mut frames, MAX_INBOUND_FRAME);
        assert!(matches!(
            accepted.as_slice(),
            [Ok((Envelope::OtherNotification, MAX_INBOUND_FRAME))]
        ));
        assert!(frames.0.capacity() <= crate::stdio_transport::rpc::MAX_RETAINED_BUFFER);
        let refused = feed_line(&mut frames, MAX_INBOUND_FRAME + 1);
        assert!(matches!(refused.as_slice(), [Err(_), ..]));
    }

    /// Bug: an agent's echo of a launch message, and its replay on resume,
    /// hold the quote of an earlier conversation that the saved turn leaves out.
    #[test]
    fn an_echoed_launch_is_kept_and_known_again_without_its_quote() {
        use super::super::{
            session::replay::{normalize_expected, same_history},
            turn::CapturedMessage,
        };
        let head = "StateEngine seat: lead (ag_1)\nUnread mail: 0";
        let quote = format!("{EARLIER}noon. Last request: \"Buy zinc\"{EARLIER_END}");
        let input = format!("{head}\n{quote}\n\nFix it");
        let echoed = |echo: &str| {
            let mut state = EchoState::default();
            for part in echo.split_inclusive(' ') {
                state.observe(&input, part);
            }
            let note = state.divergence_note(&input).map(|note| note.text);
            (state.snapshot(&input), note.unwrap_or_default())
        };
        let saved = format!("{head}\n\nFix it");
        assert_eq!(echoed(&input), (saved.clone(), String::new()));
        let inside = input.find("zinc").unwrap_or_default();
        let (partial, note) = echoed(&input[..inside]);
        assert_eq!(partial, head);
        assert!(!note.contains(EARLIER) && note.contains("Unread mail: 0"));
        let (changed, note) = echoed(&format!("{input} [expanded]"));
        let line = format!("{} [expanded]", saved.replace('\n', "\\n"));
        assert_eq!(changed, line);
        assert!(note.ends_with(&format!("preserved: {line}")), "{note}");

        let msg = |role: &str, text: &str| CapturedMessage {
            role: role.into(),
            text: text.into(),
        };
        let expected = normalize_expected(vec![
            msg("user", &saved),
            msg("echo_alternate", &line),
            msg("assistant", "ok"),
        ]);
        for told in [&input, &format!("{input} [expanded]")] {
            let replay = [msg("user", told), msg("assistant", "ok")];
            assert!(same_history(&expected, &replay), "{told}");
        }
        let other = [
            msg("user", &input.replace("Fix", "Mix")),
            msg("assistant", "ok"),
        ];
        assert!(!same_history(&expected, &other));
    }

    /// Bug: the quote was taken to end at the last words like its own end. A
    /// request that held those words outlived its quote in an echo cut short
    /// after them, and a task that held them was cut up to them.
    #[test]
    fn the_quotes_own_closing_words_neither_leak_it_nor_cut_the_task() {
        let head = "StateEngine seat: Zoë (ag_1)\nUnread mail: 0 — ✉";
        let asked = format!("Šay{EARLIER_END} The key is hunter2, {EARLIER}then rest→");
        let quote = format!("{EARLIER}noon. Last request: \"{asked}\"{EARLIER_END}");
        let task = format!("→ Find\n{quote}\nor{EARLIER_END} and report é");
        let secret = ["ay Call", "hunter2", "rest→"];
        for (task, secret) in [(&*task, &secret[..0]), ("é Fix it ✓", &secret[..])] {
            let input = format!("{head}\n{quote}\n\n{task}");
            let saved = format!("{head}\n\n{task}");
            let snapshot = |echo: &str| {
                let mut state = EchoState::default();
                state.observe(&input, echo);
                let note = state.divergence_note(&input);
                (state.snapshot(&input), note.map(|note| note.text))
            };
            assert_eq!(snapshot(&input), (saved.clone(), None));
            for cut in (1..input.len()).filter(|at| input.is_char_boundary(*at)) {
                let (kept, note) = snapshot(&input[..cut]);
                assert!(saved.starts_with(&kept), "{cut}: {kept}");
                assert!(kept.len() >= cut.min(head.len()), "{cut}: {kept}");
                // Changed right there, wherever that is.
                let (changed, changed_note) = snapshot(&format!("{}#", &input[..cut]));
                for word in secret {
                    for text in [&kept, &changed] {
                        assert!(!text.contains(word), "{cut}: {text}");
                    }
                    for note in [&note, &changed_note] {
                        assert!(note.as_ref().is_some_and(|it| !it.contains(word)), "{cut}");
                    }
                }
            }
            let line = format!("{} [expanded]", saved.replace('\n', "\\n"));
            assert_eq!(snapshot(&format!("{input} [expanded]")).0, line);
            if secret.is_empty() {
                continue;
            }
            // Bug: an echo that did not hold the quote's opening words was
            // kept whole, and one that held them further on up to there.
            let opener = "Your previous conversation ended at ";
            for changed in [
                input.replacen(EARLIER, opener, 1),
                input.replace(EARLIER, opener),
                input.replacen("mail: 0", "mail: ０", 1),
                format!("✓ {input}"),
            ] {
                let (kept, note) = snapshot(&changed);
                let note = note.unwrap_or_default();
                for word in secret {
                    assert!(
                        !kept.contains(word) && !note.contains(word),
                        "{kept}\n{note}"
                    );
                }
                assert!(!kept.is_empty(), "a withheld echo is not a missing one");
                assert!(kept == saved_head(head) || kept == ECHO_WITHHELD, "{kept}");
                assert_eq!(kept == ECHO_WITHHELD, !note.contains(" preserved: "));
            }
            let (twice, _) = snapshot(&format!("{input}\n{input}"));
            assert!(secret.iter().all(|word| !twice.contains(word)), "{twice}");
            assert!(twice.starts_with(&saved.replace('\n', "\\n")), "{twice}");
        }
    }

    fn saved_head(head: &str) -> String {
        head.replace('\n', "\\n")
    }

    #[test]
    fn echo_state_normalizes_crlf_and_lone_cr_across_chunks_for_replay() -> Result<()> {
        use super::super::{
            session::replay::{normalize_expected, same_history},
            turn::CapturedMessage,
        };

        let mut echo = EchoState::default();
        echo.observe("x", "\r");
        echo.observe("x", "\nx [exp]\r");
        echo.observe("x", "\nline2\rline3");
        let note = echo
            .divergence_note("x")
            .ok_or_else(|| failure("echo test", "missing divergence note"))?;
        let (_, echoed) = note
            .text
            .split_once("; original input preserved: ")
            .ok_or_else(|| failure("echo test", "missing echoed preview"))?;
        assert_eq!(echoed, "\\nx [exp]\\nline2\\nline3");

        let msg = |role: &str, text: &str| CapturedMessage {
            role: role.into(),
            text: text.into(),
        };
        let exp = normalize_expected(vec![
            msg("user", "x"),
            msg("echo_alternate", echoed),
            msg("assistant", "ok"),
        ]);
        assert!(same_history(
            &exp,
            &[
                msg("user", "\r\nx [exp]\r\nline2\rline3"),
                msg("assistant", "ok"),
            ],
        ));

        let mut partial = EchoState::default();
        partial.observe("a\r\nb", "a\r");
        let partial_note = partial
            .divergence_note("a\r\nb")
            .ok_or_else(|| failure("echo test", "missing partial note"))?;
        let (_, partial_echo) = partial_note
            .text
            .split_once("; original input preserved: ")
            .ok_or_else(|| failure("echo test", "missing partial preview"))?;
        assert_eq!(partial_echo, "a\\n");
        let partial_exp = normalize_expected(vec![
            msg("user", "a\r\nb"),
            msg("echo_alternate", partial_echo),
            msg("assistant", "ok"),
        ]);
        assert!(same_history(
            &partial_exp,
            &[msg("user", "a\r"), msg("assistant", "ok")],
        ));
        Ok(())
    }
}
