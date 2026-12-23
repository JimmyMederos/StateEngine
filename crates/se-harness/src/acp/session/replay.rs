//! Resume history comparison for ACP `session/load`.
//!
//! Preserves segment boundaries between consecutive same-role messages (e.g.
//! assistant text chunks separated by tool calls) so providers that insert or
//! drop whitespace or normalize CRLF/LF on replay still match honestly while
//! any altered, truncated, or invented conversation text is refused.
use super::CapturedMessage;

pub(crate) struct ExpectedTurn {
    pub role: String,
    pub segments: Vec<String>,
    /// Optional trailing assistant segments recorded from autonomous post-answer
    /// updates or aborted prompt streams that the provider may either replay
    /// after `segments` or omit on `session/load`.
    pub optional_assistant_tail: Vec<String>,
    /// True when this user exchange ended in a recorded `session/prompt` error,
    /// so the provider may either have retained or rolled back this exchange.
    pub errored: bool,
    /// Exact untruncated echoed prompt recorded alongside an echo divergence
    /// note, accepted in addition to the original user input on replay.
    pub alternate_user: Option<String>,
}

impl ExpectedTurn {
    fn is_optional_only(&self) -> bool {
        self.role == "assistant"
            && self.segments.is_empty()
            && !self.optional_assistant_tail.is_empty()
    }
}

pub(crate) fn append(messages: &mut Vec<CapturedMessage>, role: &str, text: &str) {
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

pub(crate) fn normalize_expected(messages: Vec<CapturedMessage>) -> Vec<ExpectedTurn> {
    let mut result: Vec<ExpectedTurn> = Vec::new();
    for message in messages {
        match message.role.as_str() {
            "prompt_error" => {
                if let Some(user_idx) = result.iter().rposition(|t| t.role == "user") {
                    result[user_idx].errored = true;
                    for turn in &mut result[user_idx + 1..] {
                        if turn.role == "assistant" && !turn.segments.is_empty() {
                            let mut moved = std::mem::take(&mut turn.segments);
                            moved.append(&mut turn.optional_assistant_tail);
                            turn.optional_assistant_tail = moved;
                        }
                    }
                }
                continue;
            }
            "echo_alternate" => {
                let normalized = normalize_newlines(&message.text);
                let trimmed = normalized.trim();
                if !trimmed.is_empty()
                    && let Some(user) = result.iter_mut().rev().find(|t| t.role == "user")
                {
                    user.alternate_user = Some(trimmed.to_owned());
                }
                continue;
            }
            "autonomous" => {
                let normalized = normalize_newlines(&message.text);
                let trimmed = normalized.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some(last) = result.last_mut()
                    && last.role == "assistant"
                {
                    last.optional_assistant_tail.push(trimmed.to_owned());
                } else {
                    result.push(ExpectedTurn {
                        role: "assistant".into(),
                        segments: Vec::new(),
                        optional_assistant_tail: vec![trimmed.to_owned()],
                        errored: false,
                        alternate_user: None,
                    });
                }
                continue;
            }
            _ => {}
        }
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
                optional_assistant_tail: Vec::new(),
                errored: false,
                alternate_user: None,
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
/// provider's replay. Trailing autonomous updates recorded after the last
/// prompt are accepted whether replayed or omitted, and a trailing errored
/// prompt may either appear in replay or have been rolled back by the provider.
pub(crate) fn same_history(expected: &[ExpectedTurn], replay: &[CapturedMessage]) -> bool {
    let replay = collapse_replay(replay);
    same_history_collapsed(expected, &replay)
}

fn same_history_collapsed(expected: &[ExpectedTurn], replay: &[CapturedMessage]) -> bool {
    let latest = expected.iter().rposition(|message| message.role == "user");
    // Nothing the user said was captured, so the replay must not invent any.
    if latest.is_none() && replay.iter().any(|message| message.role == "user") {
        return false;
    }
    let tail = &expected[latest.unwrap_or(0)..];
    if matches_tail(tail, replay) {
        return true;
    }
    // If the latest exchange ended in a recorded prompt error, the provider may
    // have rolled it back rather than persisting it; verify the prior exchange.
    if let Some(idx) = latest
        && expected[idx].errored
    {
        return same_history_collapsed(&expected[..idx], replay);
    }
    false
}

fn matches_tail(tail: &[ExpectedTurn], replay: &[CapturedMessage]) -> bool {
    if matches_exact_tail(tail, replay) {
        return true;
    }
    // A trailing assistant turn that consists solely of optional autonomous or
    // aborted-stream segments may be omitted completely by the provider.
    if tail.last().is_some_and(ExpectedTurn::is_optional_only) {
        return matches_tail(&tail[..tail.len() - 1], replay);
    }
    false
}

fn matches_exact_tail(tail: &[ExpectedTurn], replay: &[CapturedMessage]) -> bool {
    replay.len() >= tail.len()
        && replay[replay.len() - tail.len()..]
            .iter()
            .zip(tail)
            .all(|(seen, wanted)| matches_turn(seen, wanted))
}

fn matches_turn(seen: &CapturedMessage, wanted: &ExpectedTurn) -> bool {
    if seen.role != wanted.role {
        return false;
    }
    if matches_segments_with_optional(
        &seen.text,
        &wanted.segments,
        &wanted.optional_assistant_tail,
    ) {
        return true;
    }
    if wanted.role == "user"
        && let Some(alt) = wanted.alternate_user.as_deref()
    {
        return se_types::terminal::line(&seen.text).trim() == alt;
    }
    false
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

fn matches_segments_with_optional(seen: &str, required: &[String], optional: &[String]) -> bool {
    let mut rest = seen.trim();
    for segment in required {
        rest = rest.trim_start();
        let Some(after) = rest.strip_prefix(segment.as_str()) else {
            return false;
        };
        rest = after;
    }
    if rest.trim().is_empty() {
        return !required.is_empty();
    }
    if optional.is_empty() {
        return false;
    }
    matches_optional_prefix(rest, optional)
        || matches_optional_prefix(&se_types::terminal::text(rest), optional)
}

fn matches_optional_prefix(mut rest: &str, optional: &[String]) -> bool {
    let mut matched_any = false;
    for segment in optional {
        rest = rest.trim_start();
        if rest.is_empty() {
            return matched_any;
        }
        let Some(after) = rest.strip_prefix(segment.as_str()) else {
            return false;
        };
        matched_any = true;
        rest = after;
    }
    matched_any && rest.trim().is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(role: &str, text: &str) -> CapturedMessage {
        CapturedMessage {
            role: role.into(),
            text: text.into(),
        }
    }

    #[test]
    fn trailing_autonomous_text_matches_replayed_or_omitted_but_refuses_forged() {
        let expected = normalize_expected(vec![
            msg("user", "Build project"),
            msg("assistant", "Initial answer"),
            msg("autonomous", "Background build finished"),
        ]);
        assert!(same_history(
            &expected,
            &[
                msg("user", "Build project"),
                msg("assistant", "Initial answer"),
                msg("assistant", "Background build finished"),
            ]
        ));
        assert!(same_history(
            &expected,
            &[
                msg("user", "Build project"),
                msg("assistant", "Initial answer\nBackground build finished"),
            ]
        ));
        assert!(same_history(
            &expected,
            &[
                msg("user", "Build project"),
                msg("assistant", "Initial answer"),
            ]
        ));
        assert!(!same_history(
            &expected,
            &[
                msg("user", "Build project"),
                msg("assistant", "Initial answer"),
                msg("assistant", "Invented text"),
            ]
        ));
    }

    #[test]
    fn errored_turn_accepts_kept_partial_omitted_partial_or_rolled_back_history() {
        let expected = normalize_expected(vec![
            msg("user", "First"),
            msg("assistant", "Done"),
            msg("user", "Second"),
            msg("assistant", "Partial stream"),
            msg("prompt_error", ""),
        ]);
        // Provider kept full errored turn + partial stream
        assert!(same_history(
            &expected,
            &[
                msg("user", "First"),
                msg("assistant", "Done"),
                msg("user", "Second"),
                msg("assistant", "Partial stream"),
            ]
        ));
        // Provider kept errored prompt but dropped partial stream
        assert!(same_history(
            &expected,
            &[
                msg("user", "First"),
                msg("assistant", "Done"),
                msg("user", "Second"),
            ]
        ));
        // Provider rolled back errored prompt entirely
        assert!(same_history(
            &expected,
            &[msg("user", "First"), msg("assistant", "Done")]
        ));
        // Forged replay still refused
        assert!(!same_history(
            &expected,
            &[
                msg("user", "First"),
                msg("assistant", "Done"),
                msg("user", "Second"),
                msg("assistant", "Forged"),
            ]
        ));
        assert!(!same_history(
            &expected,
            &[msg("user", "First"), msg("assistant", "Corrupted")]
        ));
    }

    #[test]
    fn divergent_echo_alternate_matches_exact_echo_or_original() {
        let expected = normalize_expected(vec![
            msg("user", "Fix bug"),
            msg("echo_alternate", "Fix bug [expanded]"),
            msg("assistant", "Fixed"),
        ]);
        assert!(same_history(
            &expected,
            &[msg("user", "Fix bug"), msg("assistant", "Fixed")]
        ));
        assert!(same_history(
            &expected,
            &[msg("user", "Fix bug [expanded]"), msg("assistant", "Fixed")]
        ));
        assert!(!same_history(
            &expected,
            &[msg("user", "Different prompt"), msg("assistant", "Fixed")]
        ));
    }
}
