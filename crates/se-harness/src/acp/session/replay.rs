//! Resume history comparison for ACP `session/load`.
//!
//! Models expected conversation history as distinct user exchanges rather than
//! merging consecutive prompts across recorded errors, so rolled-back failed
//! prompts, retained errored prompts, divergent prompt echoes, partial replies,
//! and post-answer autonomous segments all match honestly while losing the
//! latest successful exchange or forging conversation text from the latest
//! successful exchange onward is refused.
use super::CapturedMessage;
use se_core::ops::continuity::recorded_for;
use std::{borrow::Cow, collections::HashSet};

#[derive(Debug, Clone, Default)]
pub(crate) struct ExpectedHistory {
    /// Committed assistant text recorded before any user prompt.
    leading_assistant: Vec<String>,
    /// Autonomous assistant text recorded before any user prompt.
    leading_autonomous: Vec<String>,
    /// Distinct user exchanges in chronological order (never merged across
    /// consecutive prompts).
    exchanges: Vec<ExpectedExchange>,
}

#[derive(Debug, Clone, Default)]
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
    let mut history = ExpectedHistory::default();
    for message in messages {
        if message.role == "prompt_error" {
            if let Some(ex) = history.exchanges.last_mut() {
                ex.errored = true;
                if !ex.assistant_required.is_empty() {
                    let mut moved = std::mem::take(&mut ex.assistant_required);
                    moved.append(&mut ex.assistant_partial);
                    ex.assistant_partial = moved;
                }
            }
            continue;
        }
        let normalized = normalize_newlines(&message.text);
        let trimmed = normalized.trim();
        if trimmed.is_empty() {
            continue;
        }
        match message.role.as_str() {
            "echo_alternate" => {
                if let Some(ex) = history.exchanges.last_mut() {
                    ex.alternate_user = Some(trimmed.to_owned());
                }
            }
            "autonomous" => match history.exchanges.last_mut() {
                Some(ex) => ex.autonomous_after.push(trimmed.to_owned()),
                None => history.leading_autonomous.push(trimmed.to_owned()),
            },
            "user" => history.exchanges.push(ExpectedExchange {
                user: trimmed.to_owned(),
                ..Default::default()
            }),
            "assistant" => match history.exchanges.last_mut() {
                Some(ex) if ex.errored => ex.assistant_partial.push(trimmed.to_owned()),
                Some(ex) => ex.assistant_required.push(trimmed.to_owned()),
                None => history.leading_assistant.push(trimmed.to_owned()),
            },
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
    push_assistant_steps(&mut steps, &expected.leading_assistant, false, None);
    push_assistant_steps(&mut steps, &expected.leading_autonomous, true, None);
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
        let (assistant, skip_to) = if ex.errored {
            (
                &ex.assistant_partial,
                Some(steps.len() + 1 + ex.assistant_partial.len()),
            )
        } else {
            (&ex.assistant_required, None)
        };
        steps.push(Step {
            kind: StepKind::User {
                primary: ex.user.as_str(),
                alternate: ex.alternate_user.as_deref(),
            },
            skip_to,
        });
        push_assistant_steps(steps, assistant, false, skip_to);
        push_assistant_steps(steps, &ex.autonomous_after, true, None);
    }
}

fn push_assistant_steps<'a>(
    steps: &mut Vec<Step<'a>>,
    segs: &'a [String],
    autonomous: bool,
    skip_to: Option<usize>,
) {
    for seg in segs {
        let skip = if autonomous {
            Some(steps.len() + 1)
        } else {
            skip_to
        };
        steps.push(Step {
            kind: StepKind::Assistant {
                text: seg.as_str(),
                sanitize: autonomous,
            },
            skip_to: skip,
        });
    }
}

struct Matcher<'a> {
    replay: &'a [CapturedMessage],
    visited: HashSet<(usize, usize, usize)>,
    stack: Vec<(usize, usize, usize)>,
}

impl<'a> Matcher<'a> {
    fn push(&mut self, next: (usize, usize, usize)) {
        if self.visited.insert(next) {
            self.stack.push(next);
        }
    }

    fn try_match(&mut self, pos: (usize, usize, usize), target: &str, mode: SanitizeMode) {
        if let Some((next_msg, next_off)) = match_at(self.replay, pos.1, pos.2, target, mode) {
            self.push((pos.0 + 1, next_msg, next_off));
        }
    }

    fn push_candidate_matches(&mut self, step: &Step<'_>, state: (usize, usize, usize)) {
        let Some(msg) = self.replay.get(state.1) else {
            return;
        };
        if msg.role != step.role() {
            return;
        }
        let pos = (state.0, state.1, skip_ws_offset(&msg.text, state.2));
        let is_autonomous = matches!(step.kind, StepKind::Assistant { sanitize: true, .. });
        for (target, mode) in step.candidates().into_iter().flatten() {
            self.try_match(pos, target, mode);
            if mode != SanitizeMode::None && target.starts_with('\\') {
                self.try_leading_escaped_ws(pos, target, mode, is_autonomous);
            }
        }
    }

    fn try_leading_escaped_ws(
        &mut self,
        pos: (usize, usize, usize),
        target: &str,
        mode: SanitizeMode,
        is_autonomous: bool,
    ) {
        let (byte_len, target_units, _) = scan_leading_escaped_ws(target, mode, usize::MAX);
        if target_units == 0 {
            return;
        }
        if let Some(stripped) = target.get(byte_len..) {
            if !stripped.is_empty() {
                self.try_match(pos, stripped, mode);
            } else if is_autonomous {
                self.push((pos.0 + 1, pos.1, pos.2));
            }
        }
        let Some(rest) = self.replay.get(pos.1).and_then(|m| m.text.get(pos.2..)) else {
            return;
        };
        if !rest.starts_with('\\') {
            return;
        }
        let (_, rest_units, last_esc) = scan_leading_escaped_ws(rest, mode, target_units);
        for keep in [rest_units, last_esc] {
            if keep > 0 && keep < target_units {
                let (drop_len, _, _) = scan_leading_escaped_ws(target, mode, target_units - keep);
                if let Some(suffix) = target.get(drop_len..)
                    && !suffix.is_empty()
                {
                    self.try_match(pos, suffix, mode);
                }
            }
            if rest_units == last_esc {
                break;
            }
        }
    }
}

fn scan_leading_escaped_ws(s: &str, mode: SanitizeMode, max_units: usize) -> (usize, usize, usize) {
    let (mut byte_len, mut units, mut last_esc) = (0, 0, 0);
    while units < max_units
        && let Some(tail) = s.get(byte_len..)
        && let Some(step) = next_leading_escaped_ws(tail, mode)
    {
        byte_len += step;
        units += 1;
        if tail.starts_with('\\') {
            last_esc = units;
        }
    }
    (byte_len, units, last_esc)
}

fn next_leading_escaped_ws(s: &str, mode: SanitizeMode) -> Option<usize> {
    let first = s.chars().next()?;
    if first.is_whitespace() {
        return Some(first.len_utf8());
    }
    if first != '\\' || mode == SanitizeMode::None {
        return None;
    }
    if s.starts_with("\\r")
        || (mode == SanitizeMode::Line && (s.starts_with("\\n") || s.starts_with("\\t")))
    {
        return Some(2);
    }
    let after = s.strip_prefix("\\u{")?;
    let close = after.as_bytes().iter().take(7).position(|&b| b == b'}')?;
    let ch = char::from_u32(u32::from_str_radix(after.get(..close)?, 16).ok()?)?;
    let len = 4 + close;
    let mut buf = [0u8; 4];
    let raw = ch.encode_utf8(&mut buf);
    let esc = match mode {
        SanitizeMode::Text => se_types::terminal::text(raw),
        SanitizeMode::Line => se_types::terminal::line(raw),
        SanitizeMode::None => return None,
    };
    (ch.is_whitespace() && s.get(..len) == Some(esc.as_ref())).then_some(len)
}

fn matches_from(steps: &[Step<'_>], replay: &[CapturedMessage], start_msg: usize) -> bool {
    let mut matcher = Matcher {
        replay,
        visited: HashSet::new(),
        stack: Vec::with_capacity(steps.len().saturating_add(1)),
    };
    matcher.push((0, start_msg, 0));

    while let Some(state @ (step_idx, msg_idx, byte_off)) = matcher.stack.pop() {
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
            matcher.push((skip_to, msg_idx, byte_off));
        }
        matcher.push_candidate_matches(step, state);
    }
    false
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
    let next_off = skip_ws_offset(&msg.text, new_off);
    if next_off >= msg.text.len() {
        (msg_idx + 1, 0)
    } else {
        (msg_idx, next_off)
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
    // The agent replays the whole launch message, not what was saved of it.
    for message in collapsed.iter_mut().filter(|it| it.role == "user") {
        message.text = recorded_for(se_store::Role::User, &message.text).into_owned();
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

    #[test]
    fn split_frame_leading_newline_echo_matches_real_append_and_refuses_forged() {
        let replay_frames = |frames: &[&str]| {
            let mut msgs = Vec::new();
            for frame in frames {
                append(&mut msgs, "user", frame);
            }
            append(&mut msgs, "assistant", "ok");
            msgs
        };

        let exp = normalize_expected(vec![u("x"), echo("\\nx [e]"), a("ok")]);
        for seq in [
            &["\nx [e]"][..],
            &["\n", "x [e]"][..],
            &["\r\n", "x [e]"][..],
            &["\n", " x [e]"][..],
        ] {
            assert!(same_history(&exp, &replay_frames(seq)), "seq={seq:?}");
        }
        assert!(!same_history(&exp, &replay_frames(&["\n", "forged"])));

        let spaced = normalize_expected(vec![u("x"), echo("\\n x [e]"), a("ok")]);
        assert!(same_history(&spaced, &replay_frames(&["\n", " x [e]"])));
        assert!(!same_history(&spaced, &replay_frames(&["\n", " forged"])));

        let literal = normalize_expected(vec![u("x"), echo("\\n\\nx [e]"), a("ok")]);
        assert!(same_history(&literal, &replay_frames(&["\n", "\\nx [e]"])));
        assert!(same_history(&literal, &replay_frames(&["\n\\nx [e]"])));
        assert!(!same_history(
            &literal,
            &replay_frames(&["\n", "\\nforged"])
        ));
        assert!(!same_history(&literal, &replay_frames(&["\n", "forged"])));
    }

    #[test]
    fn long_escaped_whitespace_autonomous_and_errored_echoes_stay_linear_and_honest() {
        let raw_vts = "\u{b}".repeat(20_000);
        let esc_vts = "\\u{b}".repeat(20_000);
        let half_esc = "\\u{b}".repeat(10_000);
        let honest = [u("u1"), a("a1"), a(&format!("{raw_vts}end"))];
        let fused = [u("u1"), a(&format!("a1{raw_vts}end"))];
        let forged = [u("u1"), a("a1"), a(&format!("{raw_vts}forged"))];
        let plain_forged = [u("u1"), a("a1"), a("forged")];

        let single = normalize_expected(vec![u("u1"), a("a1"), auto(&format!("{esc_vts}end"))]);
        assert!(same_history(&single, &honest));
        assert!(!same_history(&single, &forged));
        assert!(!same_history(&single, &plain_forged));

        let split = normalize_expected(vec![
            u("u1"),
            a("a1"),
            auto(&half_esc),
            auto(&format!("{half_esc}end")),
        ]);
        assert!(same_history(&split, &honest));
        assert!(same_history(&split, &fused));
        assert!(!same_history(&split, &forged));
        assert!(!same_history(&split, &plain_forged));

        let mut errs = vec![u("anchor"), a("done")];
        let nl400 = format!("{}echo", "\\n".repeat(400));
        for _ in 0..5 {
            errs.extend([u("retry"), echo(&nl400), err()]);
        }
        let err_exp = normalize_expected(errs);
        let forged_nl = [
            u("anchor"),
            a("done"),
            u(&format!("{}forged", "\n".repeat(20_000))),
        ];
        let honest_nl = [
            u("anchor"),
            a("done"),
            u(&format!("{}echo", "\n".repeat(400))),
        ];
        assert!(!same_history(&err_exp, &forged_nl));
        assert!(same_history(&err_exp, &honest_nl));
    }
}
