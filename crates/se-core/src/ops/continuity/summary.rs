//! The summary a provider wrote when it shortened a conversation: the fullest
//! note there is of what the agent was doing, and the agent never sees it
//! again once a new conversation or another model takes over.
use super::{identity::Identity, read, types::RecentTurn};
use crate::{commit::Cx, ops::transcript::Compacted, store_error::store_error};
use se_store::{
    EventBody, EventHeader, EventKind, HistoryDirection, HistoryQuery, Role, Snapshot, StoredText,
    TranscriptFilter,
};
use se_types::{AgentId, Result};

/// How Claude opens it.
pub(super) const OPENING: &str = "This session is being continued from a previous conversation";
/// Claude's and Grapt's heading over the tasks they left open. The next step
/// follows it, in Claude's up to a note about its own files.
const LEFT: [&str; 2] = ["Pending Tasks", "Open Items and Blockers"];
const CLOSING: &str = "\nIf you need specific details from before compaction";

/// The summary written at a compaction: with it, or in one of the first turns
/// after it.
pub(super) fn find<R: Snapshot>(
    agent: &AgentId,
    compacted: Compacted,
    cx: &mut Cx<'_, R>,
) -> Result<Option<(EventHeader, String)>> {
    if let Some(summary) = compacted.summary {
        return Ok(Some((compacted.header, summary)));
    }
    let query = HistoryQuery {
        agent: Some(agent.clone()),
        session: None,
        kinds: vec![EventKind::SessionTurn],
        families: Vec::new(),
        transcript: TranscriptFilter::Chat,
        since: Some(compacted.at),
        direction: HistoryDirection::OldestFirst,
    };
    let page = cx
        .read
        .history(query, read::budget(4)?)
        .map_err(|e| store_error(&e))?;
    Ok(page.into_items().into_iter().find_map(|event| {
        let EventBody::SessionTurn {
            role: Role::User,
            text: StoredText::Present(text),
            ..
        } = &event.body
        else {
            return None;
        };
        let text = text
            .as_str()
            .trim_start()
            .starts_with(OPENING)
            .then(|| text.as_str().to_owned())?;
        Some((event.header, text))
    }))
}

/// The summary as resume shows it, within `width` bytes: whole, or else the
/// open tasks onward.
pub(super) fn shown<R: Snapshot>(
    identity: &Identity,
    compacted: Compacted,
    width: usize,
    cx: &mut Cx<'_, R>,
) -> Result<Option<RecentTurn>> {
    let Some((header, text)) = find(&identity.principal.agent.id, compacted, cx)? else {
        return Ok(None);
    };
    let command =
        identity.command(["history".into(), "--event".into(), header.event.to_string()])?;
    turn(header, text, width, command).map(Some)
}

pub(super) fn turn(
    header: EventHeader,
    text: String,
    width: usize,
    command: crate::ops::AgentCommand,
) -> Result<RecentTurn> {
    let part = (text.len() > width).then(|| left_to_do(&text).to_owned());
    let mut turn = RecentTurn::whole(header, Role::User, text, command)?;
    if let Some(part) = part {
        turn.show(part);
        turn.shrink(width);
    }
    Ok(turn)
}

/// From the heading over the open tasks to the closing note, or everything
/// before that note when the summary has no such heading.
fn left_to_do(text: &str) -> &str {
    let text = text.rfind(CLOSING).map_or(text, |end| &text[..end]);
    let heading = |line: &str| {
        let line = line.trim_start_matches(|c: char| c.is_ascii_digit() || "#*. ".contains(c));
        LEFT.iter().any(|left| line.starts_with(left))
    };
    let mut start = 0;
    for line in text.split_inclusive('\n') {
        if heading(line) {
            return text[start..].trim_end();
        }
        start += line.len();
    }
    text.trim_end()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_summary_shows_the_tasks_left_open_onward() {
        let body = "This session is being continued from a previous conversation that ran out of context.\n\nSummary:\n1. Primary Request and Intent:\n   Fix it, as in Pending Tasks below.\n\n";
        let end = "\n\nIf you need specific details from before compaction, read the transcript.";
        for heading in [
            "7. Pending Tasks:",
            "## 7. Pending Tasks",
            "**Pending Tasks**",
            "## Open Items and Blockers",
        ] {
            let left = format!("{heading}\n   - Ship it\n\n8. Current Work:\n   Tests run é");
            assert_eq!(left_to_do(&format!("{body}{left}{end}")), left);
        }
        assert_eq!(left_to_do(&format!("{body}{end}")), body.trim_end());
        assert_eq!(left_to_do(""), "");
    }
}
