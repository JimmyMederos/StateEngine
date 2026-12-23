//! Resume history comparison for ACP `session/load`.
//!
//! Models expected conversation history as distinct user exchanges rather than
//! merging consecutive prompts across recorded errors, so rolled-back failed
//! prompts, retained errored prompts, divergent prompt echoes, partial replies,
//! and post-answer autonomous segments all match honestly while losing the
//! latest successful exchange or forging conversation text is refused.
use super::CapturedMessage;
use std::{borrow::Cow, collections::HashSet};

#[derive(Debug, Clone)]
pub(crate) struct ExpectedHistory {
    /// Committed assistant text recorded before any user prompt.
    leading_assistant: Vec<String>,
    /// Autonomous assistant text recorded before any user prompt.
    leading_autonomous: Vec<String>,
    /// Distinct user exchanges in chronological order (never merged across
    /// consecutive prompts).
    exchanges: Vec<ExpectedExchange>,
}

#[derive(Debug, Clone)]
struct ExpectedExchange {
    user: String,
    /// Exact untruncated echoed prompt recorded alongside an echo divergence
    /// note, accepted in addition to `user` strictly for this exchange.
    alternate_user: Option<String>,
    /// True when this exchange ended in a recorded `session/prompt` error, so
    /// the provider may have retained or rolled back its user and partial text.
    errored: bool,
    /// Committed assistant segments for a non-errored exchange (empty if `errored`).
    assistant_required: Vec<String>,
    /// Partial assistant segments captured before `prompt_error`; kept as a
    /// prefix or omitted independently of `autonomous_after`.
    assistant_partial: Vec<String>,
    /// Autonomous assistant text segments recorded after this exchange; each
    /// segment may be replayed or omitted in order.
    autonomous_after: Vec<String>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum SanitizeMode {
    None,
    Text,
    Line,
}

enum StepKind<'a> {
    User {
        primary: &'a str,
        alternate: Option<&'a str>,
    },
    Assistant {
        text: &'a str,
        sanitize: bool,
    },
}

struct Step<'a> {
    kind: StepKind<'a>,
    skip_to: Option<usize>,
}

impl<'a> Step<'a> {
    fn role(&self) -> &'static str {
        match self.kind {
            StepKind::User { .. } => "user",
            StepKind::Assistant { .. } => "assistant",
        }
    }

    fn candidates(&self) -> [Option<(&'a str, SanitizeMode)>; 2] {
        match self.kind {
            StepKind::User { primary, alternate } => [
                Some((primary, SanitizeMode::None)),
                alternate.map(|alt| (alt, SanitizeMode::Line)),
            ],
            StepKind::Assistant { text, sanitize } => [
                Some((
                    text,
                    if sanitize {
                        SanitizeMode::Text
                    } else {
                        SanitizeMode::None
                    },
                )),
                None,
            ],
        }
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

pub(crate) fn normalize_expected(messages: Vec<CapturedMessage>) -> ExpectedHistory {
    let mut history = ExpectedHistory {
        leading_assistant: Vec::new(),
        leading_autonomous: Vec::new(),
        exchanges: Vec::new(),
    };
    for message in messages {
        match message.role.as_str() {
            "prompt_error" => {
                if let Some(ex) = history.exchanges.last_mut() {
                    ex.errored = true;
                    if !ex.assistant_required.is_empty() {
                        let mut moved = std::mem::take(&mut ex.assistant_required);
                        moved.append(&mut ex.assistant_partial);
                        ex.assistant_partial = moved;
                    }
                }
            }
            "echo_alternate" => {
                let normalized = normalize_newlines(&message.text);
                let trimmed = normalized.trim();
                if !trimmed.is_empty()
                    && let Some(ex) = history.exchanges.last_mut()
                {
                    ex.alternate_user = Some(trimmed.to_owned());
                }
            }
            "autonomous" => {
                let normalized = normalize_newlines(&message.text);
                let trimmed = normalized.trim();
                if !trimmed.is_empty() {
                    if let Some(ex) = history.exchanges.last_mut() {
                        ex.autonomous_after.push(trimmed.to_owned());
                    } else {
                        history.leading_autonomous.push(trimmed.to_owned());
                    }
                }
            }
            "user" => {
                let normalized = normalize_newlines(&message.text);
                let trimmed = normalized.trim();
                if !trimmed.is_empty() {
                    history.exchanges.push(ExpectedExchange {
                        user: trimmed.to_owned(),
                        alternate_user: None,
                        errored: false,
                        assistant_required: Vec::new(),
                        assistant_partial: Vec::new(),
                        autonomous_after: Vec::new(),
                    });
                }
            }
            "assistant" => {
                let normalized = normalize_newlines(&message.text);
                let trimmed = normalized.trim();
                if !trimmed.is_empty() {
                    if let Some(ex) = history.exchanges.last_mut() {
                        if ex.errored {
                            ex.assistant_partial.push(trimmed.to_owned());
                        } else {
                            ex.assistant_required.push(trimmed.to_owned());
                        }
                    } else {
                        history.leading_assistant.push(trimmed.to_owned());
                    }
                }
            }
            _ => {}
        }
    }
    history
}

/// A loaded conversation must end with the last non-errored captured exchange
/// (if one exists) plus any valid retained subset of subsequent errored
/// exchanges and autonomous updates, with nothing invented after it. Roles must
/// match exactly; line endings are normalized (`\r\n`/`\r` -> `\n`), and
/// consecutive segments of the same role may be separated by arbitrary
/// whitespace in the provider's replay.
pub(crate) fn same_history(expected: &ExpectedHistory, replay: &[CapturedMessage]) -> bool {
    let replay = collapse_replay(replay);
    let Some(anchor_idx) = expected.exchanges.iter().rposition(|ex| !ex.errored) else {
        return match_without_anchor(expected, &replay);
    };

    // Fast path: replay ends cleanly at the anchor exchange (and any trailing
    // errored exchanges or autonomous segments after it).
    if match_suffix_from_user(
        &compile_exchanges(&expected.exchanges[anchor_idx..]),
        &replay,
    ) {
        return true;
    }

    // Fallback: preceding exchanges that emitted no required assistant text
    // (such as an errored user prompt or a tool-only turn) may have fused into
    // the same collapsed `"user"` message immediately before the anchor prompt.
    let mut first_start = anchor_idx;
    while first_start > 0
        && expected.exchanges[first_start - 1]
            .assistant_required
            .is_empty()
    {
        first_start -= 1;
    }
    for start in (first_start..anchor_idx).rev() {
        // An errored exchange is already optional inside any earlier window, so
        // only compile boundaries at `first_start` or right after a non-errored
        // tool-only turn.
        if start > first_start && expected.exchanges[start - 1].errored {
            continue;
        }
        if match_suffix_from_user(&compile_exchanges(&expected.exchanges[start..]), &replay) {
            return true;
        }
    }
    false
}

fn match_without_anchor(expected: &ExpectedHistory, replay: &[CapturedMessage]) -> bool {
    if expected.exchanges.is_empty()
        && expected.leading_assistant.is_empty()
        && expected.leading_autonomous.is_empty()
    {
        return !replay.iter().any(|m| m.role == "user");
    }
    if expected.exchanges.is_empty() && replay.iter().any(|m| m.role == "user") {
        return false;
    }
    let mut steps = Vec::new();
    for seg in &expected.leading_assistant {
        steps.push(Step {
            kind: StepKind::Assistant {
                text: seg.as_str(),
                sanitize: false,
            },
            skip_to: None,
        });
    }
    for seg in &expected.leading_autonomous {
        let next = steps.len() + 1;
        steps.push(Step {
            kind: StepKind::Assistant {
                text: seg.as_str(),
                sanitize: true,
            },
            skip_to: Some(next),
        });
    }
    push_exchange_steps(&mut steps, &expected.exchanges);
    matches_from(&steps, replay, 0)
}

fn match_suffix_from_user(steps: &[Step<'_>], replay: &[CapturedMessage]) -> bool {
    for msg_idx in (0..replay.len()).rev() {
        if replay[msg_idx].role == "user" && matches_from(steps, replay, msg_idx) {
            return true;
        }
    }
    false
}

fn compile_exchanges<'a>(exchanges: &'a [ExpectedExchange]) -> Vec<Step<'a>> {
    let mut steps = Vec::new();
    push_exchange_steps(&mut steps, exchanges);
    steps
}

fn push_exchange_steps<'a>(steps: &mut Vec<Step<'a>>, exchanges: &'a [ExpectedExchange]) {
    for ex in exchanges {
        if ex.errored {
            let after_core = steps.len() + 1 + ex.assistant_partial.len();
            steps.push(Step {
                kind: StepKind::User {
                    primary: ex.user.as_str(),
                    alternate: ex.alternate_user.as_deref(),
                },
                skip_to: Some(after_core),
            });
            for seg in &ex.assistant_partial {
                steps.push(Step {
                    kind: StepKind::Assistant {
                        text: seg.as_str(),
                        sanitize: false,
                    },
                    skip_to: Some(after_core),
                });
            }
        } else {
            steps.push(Step {
                kind: StepKind::User {
                    primary: ex.user.as_str(),
                    alternate: ex.alternate_user.as_deref(),
                },
                skip_to: None,
            });
            for seg in &ex.assistant_required {
                steps.push(Step {
                    kind: StepKind::Assistant {
                        text: seg.as_str(),
                        sanitize: false,
                    },
                    skip_to: None,
                });
            }
        }
        for seg in &ex.autonomous_after {
            let next = steps.len() + 1;
            steps.push(Step {
                kind: StepKind::Assistant {
                    text: seg.as_str(),
                    sanitize: true,
                },
                skip_to: Some(next),
            });
        }
    }
}

fn matches_from(steps: &[Step<'_>], replay: &[CapturedMessage], start_msg: usize) -> bool {
    let mut stack = Vec::with_capacity(steps.len().saturating_add(1));
    let mut visited = HashSet::new();
    let initial = (0usize, start_msg, 0usize);
    visited.insert(initial);
    stack.push(initial);

    while let Some((step_idx, msg_idx, byte_off)) = stack.pop() {
        if step_idx == steps.len() {
            if msg_idx == replay.len() && byte_off == 0 {
                return true;
            }
            continue;
        }
        let Some(step) = steps.get(step_idx) else {
            continue;
        };
        if let Some(skip_to) = step.skip_to {
            let next = (skip_to, msg_idx, byte_off);
            if visited.insert(next) {
                stack.push(next);
            }
        }
        push_candidate_matches(
            replay,
            step,
            (step_idx, msg_idx, byte_off),
            &mut visited,
            &mut stack,
        );
    }
    false
}

fn push_candidate_matches(
    replay: &[CapturedMessage],
    step: &Step<'_>,
    state: (usize, usize, usize),
    visited: &mut HashSet<(usize, usize, usize)>,
    stack: &mut Vec<(usize, usize, usize)>,
) {
    let (step_idx, msg_idx, byte_off) = state;
    let Some(msg) = replay.get(msg_idx) else {
        return;
    };
    if msg.role != step.role() {
        return;
    }
    let ws_off = skip_ws_offset(&msg.text, byte_off);
    for (target, mode) in step.candidates().into_iter().flatten() {
        if let Some((next_msg, next_off)) = match_at(replay, msg_idx, ws_off, target, mode) {
            let next = (step_idx + 1, next_msg, next_off);
            if visited.insert(next) {
                stack.push(next);
            }
        }
        if mode != SanitizeMode::None
            && byte_off < ws_off
            && target.starts_with('\\')
            && let Some(ws_slice) = msg.text.get(byte_off..ws_off)
        {
            for (rel_off, _) in ws_slice.char_indices().rev().take(target.len()) {
                if let Some((next_msg, next_off)) =
                    match_at(replay, msg_idx, byte_off + rel_off, target, mode)
                {
                    let next = (step_idx + 1, next_msg, next_off);
                    if visited.insert(next) {
                        stack.push(next);
                    }
                }
            }
        }
    }
}

fn match_at(
    replay: &[CapturedMessage],
    msg_idx: usize,
    off: usize,
    target: &str,
    mode: SanitizeMode,
) -> Option<(usize, usize)> {
    let rest = replay.get(msg_idx)?.text.get(off..)?;
    let after = strip_sanitized_prefix(rest, target, mode)?;
    let consumed = rest.len() - after.len();
    Some(advance_cursor(replay, msg_idx, off + consumed))
}

fn skip_ws_offset(text: &str, byte_off: usize) -> usize {
    let Some(tail) = text.get(byte_off..) else {
        return text.len();
    };
    text.len() - tail.trim_start().len()
}

fn advance_cursor(replay: &[CapturedMessage], msg_idx: usize, new_off: usize) -> (usize, usize) {
    let Some(msg) = replay.get(msg_idx) else {
        return (replay.len(), 0);
    };
    if skip_ws_offset(&msg.text, new_off) >= msg.text.len() {
        (msg_idx + 1, 0)
    } else {
        (msg_idx, new_off)
    }
}

fn strip_sanitized_prefix<'a>(rest: &'a str, target: &str, mode: SanitizeMode) -> Option<&'a str> {
    if let Some(after) = rest.strip_prefix(target) {
        return Some(after);
    }
    if mode == SanitizeMode::None {
        return None;
    }
    let mut rem = target;
    for (idx, ch) in rest.char_indices() {
        if rem.is_empty() {
            return rest.get(idx..);
        }
        let slice = rest.get(idx..idx + ch.len_utf8())?;
        let escaped = match mode {
            SanitizeMode::None => Cow::Borrowed(slice),
            SanitizeMode::Text => se_types::terminal::text(slice),
            SanitizeMode::Line => se_types::terminal::line(slice),
        };
        rem = rem.strip_prefix(escaped.as_ref())?;
    }
    rem.is_empty().then_some("")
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

pub(crate) fn normalize_newlines(text: &str) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(role: &str, text: &str) -> CapturedMessage {
        CapturedMessage {
            role: role.into(),
            text: text.into(),
        }
    }
    fn u(text: &str) -> CapturedMessage {
        msg("user", text)
    }
    fn a(text: &str) -> CapturedMessage {
        msg("assistant", text)
    }
    fn auto(text: &str) -> CapturedMessage {
        msg("autonomous", text)
    }
    fn err() -> CapturedMessage {
        msg("prompt_error", "")
    }
    fn echo(text: &str) -> CapturedMessage {
        msg("echo_alternate", text)
    }

    #[test]
    fn trailing_autonomous_text_matches_replayed_or_omitted_but_refuses_forged() {
        let exp = normalize_expected(vec![u("Build"), a("Init"), auto("Bg done")]);
        assert!(same_history(&exp, &[u("Build"), a("Init"), a("Bg done")]));
        assert!(same_history(&exp, &[u("Build"), a("Init\nBg done")]));
        assert!(same_history(&exp, &[u("Build"), a("Init")]));
        assert!(!same_history(&exp, &[u("Build"), a("Init"), a("Invented")]));
    }

    #[test]
    fn errored_turn_accepts_kept_partial_omitted_partial_or_rolled_back_history() {
        let exp = normalize_expected(vec![
            u("First"),
            a("Done"),
            u("Second"),
            a("Partial stream"),
            err(),
        ]);
        assert!(same_history(
            &exp,
            &[u("First"), a("Done"), u("Second"), a("Partial stream")]
        ));
        assert!(same_history(&exp, &[u("First"), a("Done"), u("Second")]));
        assert!(same_history(&exp, &[u("First"), a("Done")]));
        assert!(!same_history(
            &exp,
            &[u("First"), a("Done"), u("Second"), a("Forged")]
        ));
        assert!(!same_history(&exp, &[u("First"), a("Corrupted")]));
    }

    #[test]
    fn divergent_echo_alternate_matches_exact_echo_or_original() {
        let exp = normalize_expected(vec![u("Fix bug"), echo("Fix bug [expanded]"), a("Fixed")]);
        assert!(same_history(&exp, &[u("Fix bug"), a("Fixed")]));
        assert!(same_history(&exp, &[u("Fix bug [expanded]"), a("Fixed")]));
        assert!(!same_history(&exp, &[u("Different"), a("Fixed")]));
    }

    #[test]
    fn errored_prompt_before_successful_prompt_accepts_rollback_or_keep_and_refuses_loss() {
        let exp = normalize_expected(vec![u("u1"), a("a1"), u("u2"), err(), u("u3"), a("a3")]);
        // Rolled back failed u2
        assert!(same_history(&exp, &[u("u1"), a("a1"), u("u3"), a("a3")]));
        // Kept failed u2 with no assistant output (fused with u3)
        assert!(same_history(
            &exp,
            &[u("u1"), a("a1"), u("u2"), u("u3"), a("a3")]
        ));
        assert!(same_history(
            &exp,
            &[u("u1"), a("a1"), u("u2\nu3"), a("a3")]
        ));
        // Lost successful u3/a3 -> refuse
        assert!(!same_history(&exp, &[u("u1"), a("a1")]));
        // Forged prefix before u3 -> refuse
        assert!(!same_history(
            &exp,
            &[u("u1"), a("a1"), u("forged\nu3"), a("a3")]
        ));
    }

    #[test]
    fn first_prompt_errored_followed_by_successful_prompt_refuses_empty_replay() {
        let exp = normalize_expected(vec![u("u1"), err(), u("u2"), a("a2")]);
        assert!(!same_history(&exp, &[]));
        assert!(!same_history(&exp, &[u("u1")]));
        assert!(same_history(&exp, &[u("u2"), a("a2")]));
        assert!(same_history(&exp, &[u("u1"), u("u2"), a("a2")]));
    }

    #[test]
    fn two_consecutive_errored_prompts_allow_any_kept_subset_and_refuse_forged() {
        let exp = normalize_expected(vec![u("u1"), a("a1"), u("u2"), err(), u("u3"), err()]);
        assert!(same_history(&exp, &[u("u1"), a("a1")]));
        assert!(same_history(&exp, &[u("u1"), a("a1"), u("u2")]));
        assert!(same_history(&exp, &[u("u1"), a("a1"), u("u3")]));
        assert!(same_history(&exp, &[u("u1"), a("a1"), u("u2"), u("u3")]));
        assert!(!same_history(&exp, &[u("u1"), a("a1"), u("forged")]));
    }

    #[test]
    fn errored_prompt_before_divergent_echo_matches_each_prompt_independently() {
        let exp = normalize_expected(vec![
            u("u1"),
            a("a1"),
            u("u2"),
            err(),
            u("u3"),
            echo("u3 [expanded]"),
            a("a3"),
        ]);
        assert!(same_history(
            &exp,
            &[u("u1"), a("a1"), u("u3 [expanded]"), a("a3")]
        ));
        assert!(same_history(&exp, &[u("u1"), a("a1"), u("u3"), a("a3")]));
        assert!(same_history(
            &exp,
            &[u("u1"), a("a1"), u("u2\nu3 [expanded]"), a("a3")]
        ));
        assert!(!same_history(
            &exp,
            &[u("u1"), a("a1"), u("u2\nforged"), a("a3")]
        ));
    }

    #[test]
    fn rolled_back_error_followed_by_autonomous_text_accepts_replayed_or_omitted() {
        let exp = normalize_expected(vec![u("u1"), a("a1"), u("u2"), err(), auto("bg1")]);
        assert!(same_history(&exp, &[u("u1"), a("a1"), a("bg1")]));
        assert!(same_history(&exp, &[u("u1"), a("a1")]));
        assert!(same_history(&exp, &[u("u1"), a("a1"), u("u2"), a("bg1")]));
        assert!(!same_history(&exp, &[u("u1"), a("a1"), a("forged")]));
    }

    #[test]
    fn errored_partial_reply_followed_by_autonomous_text_allows_dropping_partial_only() {
        let exp = normalize_expected(vec![u("u1"), a("a1"), u("u2"), a("p2"), err(), auto("bg1")]);
        // Kept u2, dropped p2, replayed bg1
        assert!(same_history(&exp, &[u("u1"), a("a1"), u("u2"), a("bg1")]));
        // Rolled back u2+p2, replayed bg1
        assert!(same_history(&exp, &[u("u1"), a("a1"), a("bg1")]));
        // Kept all
        assert!(same_history(
            &exp,
            &[u("u1"), a("a1"), u("u2"), a("p2\nbg1")]
        ));
        // Kept u2+p2, omitted bg1
        assert!(same_history(&exp, &[u("u1"), a("a1"), u("u2"), a("p2")]));
        // Forged assistant after u2 -> refuse
        assert!(!same_history(
            &exp,
            &[u("u1"), a("a1"), u("u2"), a("forged")]
        ));
        // Rolled back u2 cannot keep orphan partial p2 -> refuse
        assert!(!same_history(&exp, &[u("u1"), a("a1"), a("p2")]));
    }

    #[test]
    fn no_anchor_chunked_autonomous_and_many_errors_stay_honest_and_fast() {
        let only_err = normalize_expected(vec![u("u1"), err()]);
        assert!(same_history(&only_err, &[]));
        assert!(same_history(&only_err, &[u("u1")]));
        assert!(!same_history(&only_err, &[u("forged")]));
        assert!(!same_history(&only_err, &[a("forged")]));

        let leading_auto = normalize_expected(vec![auto("hello"), auto("world")]);
        assert!(same_history(&leading_auto, &[]));
        assert!(same_history(&leading_auto, &[a("helloworld")]));
        assert!(same_history(&leading_auto, &[a("hello\nworld")]));
        assert!(!same_history(&leading_auto, &[u("invented")]));
        assert!(!same_history(&leading_auto, &[a("forged")]));

        let multiline_echo = normalize_expected(vec![u("u1"), echo("line1\\nline2"), a("ok")]);
        assert!(same_history(&multiline_echo, &[u("line1\nline2"), a("ok")]));

        let mut many = vec![u("anchor"), a("done")];
        for _ in 0..30 {
            many.push(u("dup"));
            many.push(err());
        }
        let exp = normalize_expected(many);
        assert!(!same_history(
            &exp,
            &[u("anchor"), a("done"), u(&"dup ".repeat(31))]
        ));
        assert!(same_history(
            &exp,
            &[u("anchor"), a("done"), u(&"dup ".repeat(15))]
        ));
    }

    #[test]
    fn leading_newline_divergent_echo_matches_standalone_and_fused_while_refusing_forged() {
        let standalone = normalize_expected(vec![u("x"), echo("\\nx [exp]"), a("ok")]);
        assert!(same_history(&standalone, &[u("\nx [exp]"), a("ok")]));
        assert!(same_history(&standalone, &[u("x"), a("ok")]));
        assert!(!same_history(&standalone, &[u("\nforged"), a("ok")]));

        let fused = normalize_expected(vec![
            u("u1"),
            a("a1"),
            u("u2"),
            err(),
            u("x"),
            echo("\\nx [exp]"),
            a("ok"),
        ]);
        assert!(same_history(
            &fused,
            &[u("u1"), a("a1"), u("\nx [exp]"), a("ok")]
        ));
        assert!(same_history(
            &fused,
            &[u("u1"), a("a1"), u("u2\nx [exp]"), a("ok")]
        ));
        assert!(same_history(
            &fused,
            &[u("u1"), a("a1"), u("u2\n\nx [exp]"), a("ok")]
        ));
        assert!(!same_history(
            &fused,
            &[u("u1"), a("a1"), u("u2\nforged"), a("ok")]
        ));
    }

    #[test]
    fn carriage_returns_in_divergent_echo_and_autonomous_match_normalized_newlines() {
        let exp = normalize_expected(vec![
            u("x"),
            echo("\\nl1\\nl2\\nl3"),
            a("ok"),
            auto("bg1\nbg2\nbg3"),
        ]);
        assert!(same_history(
            &exp,
            &[u("\r\nl1\r\nl2\rl3"), a("ok"), a("bg1\r\nbg2\rbg3"),]
        ));
        assert!(!same_history(
            &exp,
            &[u("\r\nl1\r\nl2\rl3"), a("ok"), a("forged")]
        ));
    }
}
