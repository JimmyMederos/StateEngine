//! Bounded preview of an agent's latest captured assistant reply.
//! Shared by status rows (`last_reply`) and delegate completion notices.
use crate::{commit::Cx, ops::outputs::LastReplyView, store_error::store_error};
use se_store::{
    Actor, EventBody, EventKind, HistoryDirection, HistoryQuery, ReadBudget, Role, Snapshot,
    StoredEvent, StoredText, TranscriptFilter,
};
use se_types::{AgentId, Page, PageRequest, Read, Result, SessionId};
use std::{num::NonZeroU32, time::Duration};

const REPLY_CHARS: usize = 160;
const LAST_REPLY_FALLBACK_LIMIT: u32 = 4;
const LAST_REPLY_MAX_BYTES: u32 = 256 * 1024;

/// Read the newest chat-filtered `SessionTurn` events for `session`.
/// Notice/metadata rows are excluded in SQL (`TranscriptFilter::Chat`).
pub(crate) fn latest_chat_turns<R: Snapshot>(
    session: &SessionId,
    limit: u32,
    max_bytes: u32,
    cx: &mut Cx<'_, R>,
) -> Result<Page<StoredEvent>> {
    let limit = NonZeroU32::new(limit.max(1)).unwrap_or(NonZeroU32::MIN);
    let max_bytes = NonZeroU32::new(max_bytes.max(1)).unwrap_or(NonZeroU32::MIN);
    let budget = ReadBudget {
        page: PageRequest {
            after: None,
            limit,
            max_bytes,
        },
        deadline: Duration::from_secs(2),
    };
    cx.read
        .history(
            HistoryQuery {
                agent: None,
                kinds: vec![EventKind::SessionTurn],
                families: Vec::new(),
                session: Some(session.clone()),
                transcript: TranscriptFilter::Chat,
                since: None,
                direction: HistoryDirection::NewestFirst,
            },
            budget,
        )
        .map_err(|error| store_error(&error))
}

/// Whether `line` ends with a question mark (ignoring trailing ASCII, smart,
/// or full-width closing punctuation and markdown emphasis).
pub fn line_ends_with_question(line: &str) -> bool {
    let trimmed = line.trim().trim_end_matches(|ch: char| {
        matches!(
            ch,
            '"' | '\''
                | '”'
                | '’'
                | ')'
                | ']'
                | '}'
                | '*'
                | '_'
                | '`'
                | '」'
                | '』'
                | '）'
                | '】'
                | '》'
                | '〉'
        )
    });
    let Some(before) = trimmed
        .strip_suffix('?')
        .or_else(|| trimmed.strip_suffix('？'))
    else {
        return false;
    };
    before.chars().any(char::is_alphanumeric)
}

/// Whether `line` looks like a bullet or numbered/single-letter option list item.
/// Multi-letter words followed by a period (such as `"No. "` or `"Yes. "`) are
/// intentionally rejected so prose answers after a rhetorical question are never
/// misclassified as an unanswered option list.
fn is_option_list_item(line: &str) -> bool {
    let trimmed = line.trim_start();
    if ["- ", "* ", "• ", "◦ ", "▪ ", "– ", "— "]
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
    {
        return true;
    }
    let body = trimmed.strip_prefix('(').unwrap_or(trimmed);
    let mut chars = body.chars().peekable();
    let Some(&first) = chars.peek() else {
        return false;
    };
    if first.is_ascii_digit() {
        let mut digits = 0usize;
        while chars.peek().is_some_and(char::is_ascii_digit) && digits < 3 {
            let _ = chars.next();
            digits += 1;
        }
    } else if first.is_ascii_alphabetic() {
        let _ = chars.next();
    } else {
        return false;
    }
    matches!(chars.next(), Some('.' | ')')) && matches!(chars.next(), Some(' ' | '\t'))
}

/// Select the most informative line of a reply: the last non-empty line, or
/// the question line immediately preceding a trailing bullet/numbered option list.
fn select_preview_line(text: &str) -> Option<&str> {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let &last = lines.last()?;
    if line_ends_with_question(last) {
        return Some(last);
    }
    let mut idx = lines.len();
    while idx > 0 && is_option_list_item(lines[idx - 1]) {
        idx -= 1;
    }
    if idx < lines.len() && idx > 0 && line_ends_with_question(lines[idx - 1]) {
        return Some(lines[idx - 1]);
    }
    Some(last)
}

/// Extract a concise preview from a reply. `truncated` is true only when the
/// selected line itself exceeds `REPLY_CHARS` and had characters clipped.
pub fn reply_preview(text: &str) -> Option<(String, bool, bool)> {
    let selected = select_preview_line(text)?;
    let question = line_ends_with_question(selected);
    let chars: Vec<char> = selected.chars().collect();
    let (short, truncated) = if chars.len() <= REPLY_CHARS {
        (selected.to_owned(), false)
    } else if question {
        let start = chars.len() - REPLY_CHARS;
        (chars[start..].iter().collect(), true)
    } else {
        (chars[..REPLY_CHARS].iter().collect(), true)
    };
    Some((short, truncated, question))
}

fn unreadable_reply(
    reason: impl Into<String>,
    error: Option<se_types::ErrorBody>,
) -> Read<LastReplyView> {
    Read::Unreadable {
        source: "last reply".into(),
        reason: reason.into(),
        error: error.map(Box::new),
    }
}

fn scan_chat_page(page: &Page<StoredEvent>) -> Option<Read<LastReplyView>> {
    for event in page.items() {
        let EventBody::SessionTurn { role, text, .. } = &event.body else {
            continue;
        };
        match role {
            Role::Assistant => {
                return Some(match text {
                    StoredText::Present(body) => match reply_preview(body) {
                        Some((short, truncated, ends_with_question)) => {
                            match crate::ops::receipt::timestamp(crate::ops::receipt::event_time(
                                event,
                            )) {
                                Ok(saved_at) => Read::Present {
                                    value: LastReplyView {
                                        text: short,
                                        truncated,
                                        ends_with_question,
                                        saved_at,
                                    },
                                },
                                Err(err) => unreadable_reply(err.to_string(), Some(err.body)),
                            }
                        }
                        None => Read::Absent {
                            checked: "the latest assistant reply had no visible text".into(),
                        },
                    },
                    _ => unreadable_reply("the latest assistant reply was erased", None),
                });
            }
            Role::User => {
                return Some(Read::Absent {
                    checked: "a newer user turn followed the last assistant reply".into(),
                });
            }
            Role::System | Role::Tool => continue,
        }
    }
    None
}

/// Read the latest captured assistant reply for `agent` in `session`.
/// Returns `None` when the caller is not authorized to read this agent's
/// transcript (other agents, peers, remote/guest/chief callers).
/// For authorized callers (`Human` or self `Agent`), read errors—including an
/// oversized turn exceeding the preview byte budget—degrade to
/// `Some(Read::Unreadable { .. })` instead of failing the enclosing status read.
pub fn read<R: Snapshot>(
    agent: &AgentId,
    session: Option<&SessionId>,
    cx: &mut Cx<'_, R>,
) -> Option<Read<LastReplyView>> {
    match &cx.admission.actor {
        Actor::Human(_) => {}
        Actor::Agent(caller) if caller == agent => {}
        Actor::Agent(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_) => return None,
    }
    let Some(session) = session else {
        return Some(Read::Absent {
            checked: "this agent has no launched session yet".into(),
        });
    };
    // Fast path: decode only the newest chat turn first; fall back to 4 rows
    // only when that newest row is a non-chat System/Tool turn.
    let first = match latest_chat_turns(session, 1, LAST_REPLY_MAX_BYTES, cx) {
        Ok(page) => page,
        Err(err) => return Some(unreadable_reply(err.to_string(), Some(err.body))),
    };
    if let Some(found) = scan_chat_page(&first) {
        return Some(found);
    }
    if first.next().is_none() {
        return Some(Read::Absent {
            checked: "no captured chat turns were recorded in this session yet".into(),
        });
    }
    let page = match latest_chat_turns(session, LAST_REPLY_FALLBACK_LIMIT, LAST_REPLY_MAX_BYTES, cx)
    {
        Ok(page) => page,
        Err(err) => return Some(unreadable_reply(err.to_string(), Some(err.body))),
    };
    if let Some(found) = scan_chat_page(&page) {
        return Some(found);
    }
    if page.next().is_some() {
        Some(Read::Unknown {
            what: "recent non-chat system or tool turns filled the preview window".into(),
        })
    } else {
        Some(Read::Absent {
            checked: "no captured chat turns were recorded in this session yet".into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn question_detection_handles_punctuation_quotes_and_full_width_marks() {
        assert!(line_ends_with_question("Should I push this branch?"));
        assert!(line_ends_with_question("Proceed with the deploy?\""));
        assert!(line_ends_with_question("**Ready to merge?**"));
        assert!(line_ends_with_question("続行しますか？"));
        assert!(line_ends_with_question("「続行しますか？」"));
        assert!(line_ends_with_question("（確認してもいいですか？）"));
        assert!(!line_ends_with_question("?"));
        assert!(!line_ends_with_question("All 11 tests pass."));
        assert!(!line_ends_with_question("Fixed the ? operator handling."));
    }

    #[test]
    fn preview_detects_option_lists_rejects_prose_answers_and_sets_truncated_only_on_clip() {
        let multi = "Done refactoring.\n\nAll 11 tests pass.";
        assert_eq!(
            reply_preview(multi),
            Some(("All 11 tests pass.".into(), false, false))
        );

        let answered_prose = "Did this break anything?\nNo. All 11 tests pass.";
        assert_eq!(
            reply_preview(answered_prose),
            Some(("No. All 11 tests pass.".into(), false, false))
        );

        let yes_prose = "Is everything ready?\nYes. Deployed cleanly.";
        assert_eq!(
            reply_preview(yes_prose),
            Some(("Yes. Deployed cleanly.".into(), false, false))
        );

        let options = "Which approach should I take?\n- Keep the old API\n- Replace it";
        assert_eq!(
            reply_preview(options),
            Some(("Which approach should I take?".into(), false, true))
        );

        let lettered = "Which option?\na) Fast path\nb) Safe path";
        assert_eq!(
            reply_preview(lettered),
            Some(("Which option?".into(), false, true))
        );

        let numbered = "Pick one:\n1. Fast path\n2. Safe path";
        assert_eq!(
            reply_preview(numbered),
            Some(("2. Safe path".into(), false, false))
        );

        let numbered_q = "Which path should I ship?\n1. Fast path\n2. Safe path";
        assert_eq!(
            reply_preview(numbered_q),
            Some(("Which path should I ship?".into(), false, true))
        );

        let long_q = format!("{}Should I keep going?", "a".repeat(200));
        let (text, truncated, question) = reply_preview(&long_q).unwrap_or_default();
        assert!(truncated && question);
        assert!(text.ends_with("Should I keep going?"));
        assert_eq!(text.chars().count(), REPLY_CHARS);

        let long_done = "x".repeat(200);
        let (text, truncated, question) = reply_preview(&long_done).unwrap_or_default();
        assert!(truncated && !question);
        assert_eq!(text.chars().count(), REPLY_CHARS);
    }
}
