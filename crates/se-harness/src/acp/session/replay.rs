//! Resume history comparison for ACP `session/load`.
//!
//! Preserves segment boundaries between consecutive same-role messages (e.g.
//! assistant text chunks separated by tool calls) so providers that insert or
//! drop whitespace or normalize CRLF/LF on replay still match honestly while
//! any altered, truncated, or invented conversation text is refused.
use super::CapturedMessage;

pub(super) struct ExpectedTurn {
    pub role: String,
    pub segments: Vec<String>,
}

pub(super) fn append(messages: &mut Vec<CapturedMessage>, role: &str, text: &str) {
    if text.is_empty() {
        return;
    }
    if let Some(last) = messages.last_mut()
        && last.role == role
    {
        last.text.push_str(text);
    } else if !text.trim().is_empty() {
        messages.push(CapturedMessage {
            role: role.into(),
            text: text.into(),
        });
    }
}

pub(super) fn normalize_expected(messages: Vec<CapturedMessage>) -> Vec<ExpectedTurn> {
    let mut result: Vec<ExpectedTurn> = Vec::new();
    for message in messages {
        let normalized = normalize_newlines(&message.text);
        let trimmed = normalized.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(last) = result.last_mut()
            && last.role == message.role
        {
            last.segments.push(trimmed.to_owned());
        } else {
            result.push(ExpectedTurn {
                role: message.role,
                segments: vec![trimmed.to_owned()],
            });
        }
    }
    result
}

/// A loaded conversation must end with the latest captured exchange: the last
/// user message and every reply after it, in order and with nothing after it.
/// Roles must match exactly; line endings are normalized (`\r\n`/`\r` -> `\n`)
/// and consecutive committed segments of the same role (such as assistant text
/// split across tool calls) may be separated by arbitrary whitespace in the
/// provider's replay.
pub(super) fn same_history(expected: &[ExpectedTurn], replay: &[CapturedMessage]) -> bool {
    let replay = collapse_replay(replay);
    let latest = expected.iter().rposition(|message| message.role == "user");
    // Nothing the user said was captured, so the replay must not invent any.
    if latest.is_none() && replay.iter().any(|message| message.role == "user") {
        return false;
    }
    let tail = &expected[latest.unwrap_or(0)..];
    replay.len() >= tail.len()
        && replay[replay.len() - tail.len()..]
            .iter()
            .zip(tail)
            .all(|(seen, wanted)| {
                seen.role == wanted.role && matches_segments(&seen.text, &wanted.segments)
            })
}

fn collapse_replay(replay: &[CapturedMessage]) -> Vec<CapturedMessage> {
    let mut collapsed: Vec<CapturedMessage> = Vec::new();
    for message in replay {
        let normalized = normalize_newlines(&message.text);
        if normalized.trim().is_empty() {
            continue;
        }
        if let Some(last) = collapsed.last_mut()
            && last.role == message.role
        {
            last.text.push_str(&normalized);
        } else {
            collapsed.push(CapturedMessage {
                role: message.role.clone(),
                text: normalized,
            });
        }
    }
    collapsed
}

fn normalize_newlines(text: &str) -> String {
    if !text.contains('\r') {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                let _ = chars.next();
            }
            out.push('\n');
        } else {
            out.push(ch);
        }
    }
    out
}

fn matches_segments(seen: &str, segments: &[String]) -> bool {
    let mut rest = seen.trim();
    for segment in segments {
        rest = rest.trim_start();
        let Some(after) = rest.strip_prefix(segment.as_str()) else {
            return false;
        };
        rest = after;
    }
    rest.trim().is_empty()
}
