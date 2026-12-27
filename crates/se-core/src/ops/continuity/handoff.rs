//! Deterministic, model-agnostic cross-model context handoff export.
//! Reads strictly through the caller's admitted Snapshot from committed
//! captured and published turns, working state, and active ratified decisions.
//! Every exported text passes the shared credential redaction first.
use super::{identity, packet, read, summary, types::RecentTurn};
use crate::{
    commit::Cx,
    ops::{
        inputs::{Validate, bounded},
        receipt,
    },
    scope,
    store_error::store_error,
};
use schemars::JsonSchema;
use se_store::{
    EventBody, EventKind, HistoryDirection, HistoryFamily, HistoryQuery, Role, Snapshot,
    StoredText, TranscriptFilter,
};
use se_types::{AgentId, Cursor, DecisionId, Named, Read, Result, SeError, SessionId};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

pub const MIN_HANDOFF_BYTES: u32 = 256;
pub const DEFAULT_HANDOFF_BYTES: u32 = 8192;
pub const MAX_HANDOFF_BYTES: u32 = 16384;
const TURN_LIMIT: u32 = 100;
const DECISION_LIMIT: u32 = 100;
/// Decision history pages replayed before the export reports itself incomplete.
const DECISION_PAGES: usize = 10;

fn default_budget() -> u32 {
    DEFAULT_HANDOFF_BYTES
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HandoffExport {
    /// Optional agent selector (name or ID). Bound agents default to self;
    /// owners specify a project agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// Maximum UTF-8 bytes in the exported handoff text (256..16384, default 8192).
    #[serde(default = "default_budget")]
    pub budget: u32,
    /// Optional opaque continuity cursor for incremental export.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<Cursor>,
}

impl Validate for HandoffExport {
    fn validate(&self) -> Result<()> {
        if let Some(from) = &self.from {
            bounded("from", from, 512, false)?;
        }
        if !(MIN_HANDOFF_BYTES..=MAX_HANDOFF_BYTES).contains(&self.budget) {
            return Err(SeError::invalid("budget", "256..16384 UTF-8 bytes"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct HandoffOutput {
    pub agent: Named<AgentId>,
    pub session: Option<SessionId>,
    pub text: String,
    pub bytes: u64,
    pub cursor: Cursor,
    pub complete: bool,
}

struct ActiveDecision {
    id: DecisionId,
    key: String,
    statement: String,
    rationale: Option<String>,
    active: bool,
}

enum WorkingNote {
    Absent,
    Present { text: String, clipped: bool },
    Unreadable,
}

struct PacketDraft {
    identity: identity::HandoffIdentity,
    working: WorkingNote,
    decisions: Vec<ActiveDecision>,
    /// What the provider wrote when it last shortened the conversation.
    summary: Option<RecentTurn>,
    turns: Vec<RecentTurn>,
    source_incomplete: bool,
    truncated: bool,
    budget: u32,
}

impl PacketDraft {
    fn is_complete(&self) -> bool {
        !self.source_incomplete
            && !self.truncated
            && !matches!(
                self.working,
                WorkingNote::Unreadable | WorkingNote::Present { clipped: true, .. }
            )
            && self
                .turns
                .iter()
                .chain(&self.summary)
                .all(|turn| turn.complete)
    }

    fn render(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "# Context Handoff");
        let _ = writeln!(
            out,
            "Agent: {} ({})",
            self.identity.agent.name, self.identity.agent.id
        );
        let _ = writeln!(
            out,
            "Project: {} ({})",
            self.identity.project.name, self.identity.project.id
        );
        if let Some(session) = &self.identity.session_id {
            let _ = writeln!(out, "Session: {session}");
        }
        match &self.working {
            WorkingNote::Absent => {}
            WorkingNote::Unreadable => {
                let _ = writeln!(out, "\n## Working State\n[working state unreadable]");
            }
            WorkingNote::Present { text, clipped } => {
                let _ = writeln!(out, "\n## Working State\n{text}");
                if *clipped {
                    let _ = writeln!(out, "[working state truncated]");
                }
            }
        }
        if !self.decisions.is_empty() {
            let _ = writeln!(out, "\n## Active Decisions");
            for decision in &self.decisions {
                match &decision.rationale {
                    Some(rationale) if !rationale.is_empty() => {
                        let _ = writeln!(
                            out,
                            "- {}: {} (rationale: {})",
                            decision.key, decision.statement, rationale
                        );
                    }
                    _ => {
                        let _ = writeln!(out, "- {}: {}", decision.key, decision.statement);
                    }
                }
            }
        }
        if let Some(summary) = &self.summary {
            let _ = writeln!(out, "\n## The Provider's Last Summary\n[{}]", summary.at);
            render_text(summary, &mut out);
        }
        if !self.turns.is_empty() {
            let _ = writeln!(out, "\n## Recent Turns");
            for turn in &self.turns {
                let _ = writeln!(out, "[{} {}]", turn.role, turn.at);
                render_text(turn, &mut out);
                out.push('\n');
            }
        }
        if !self.is_complete() {
            let _ = writeln!(
                out,
                "[truncated: context incomplete or trimmed to fit {} byte budget]",
                self.budget
            );
        }
        out
    }

    fn reduce(&mut self, excess: usize) -> bool {
        if self.turns.len() > 1 {
            self.turns.remove(0);
            self.truncated = true;
            return true;
        }
        // One long message must not push out what the summary says of the rest.
        if self.summary.is_some()
            && let Some(turn) = self.turns.first_mut()
        {
            let shown = turn.preview.len() + turn.tail.len();
            if turn.shrink(shown.saturating_sub(excess + 32).max(LAST_TURN)) {
                self.truncated = true;
                return true;
            }
        }
        if let Some(summary) = &mut self.summary {
            let shown = summary.preview.len() + summary.tail.len();
            if !summary.shrink(shown.saturating_sub(excess + 32).max(read::SUMMARY_MIN)) {
                self.summary = None;
            }
            self.truncated = true;
            return true;
        }
        if let WorkingNote::Present { text, clipped } = &mut self.working
            && text.len() > 256
        {
            let target = text.len().saturating_sub(excess + 32).max(256);
            if target < text.len() {
                *text = read::clip(text, target).to_owned();
                *clipped = true;
                self.truncated = true;
                return true;
            }
        }
        if !self.decisions.is_empty() {
            self.decisions.remove(0);
            self.truncated = true;
            return true;
        }
        if let Some(turn) = self.turns.first_mut() {
            let shown = turn.preview.len() + turn.tail.len();
            if turn.shrink(shown.saturating_sub(excess + 32).max(128)) {
                self.truncated = true;
                return true;
            }
        }
        if let WorkingNote::Present { text, clipped } = &mut self.working
            && !text.is_empty()
        {
            let target = text.len().saturating_sub(excess + 32);
            if target < text.len() {
                *text = read::clip(text, target).to_owned();
                *clipped = true;
                self.truncated = true;
                return true;
            }
        }
        if !self.turns.is_empty() {
            self.turns.remove(0);
            self.truncated = true;
            return true;
        }
        if matches!(self.working, WorkingNote::Present { .. }) {
            self.working = WorkingNote::Absent;
            self.truncated = true;
            return true;
        }
        false
    }
}

/// Bytes the last turn keeps while a summary could still give way.
const LAST_TURN: usize = 1024;

/// A turn's text, with what was left out of its middle.
fn render_text(turn: &RecentTurn, out: &mut String) {
    let _ = writeln!(out, "{}", turn.preview);
    if let Some(omitted) = turn.omitted_bytes {
        let _ = writeln!(
            out,
            "[{omitted} bytes omitted; full turn: {}]\n{}",
            turn.command, turn.tail
        );
    }
}

pub fn export<R: Snapshot>(input: HandoffExport, cx: &mut Cx<'_, R>) -> Result<HandoffOutput> {
    export_at_home(input, None, cx)
}

pub fn export_at_home<R: Snapshot>(
    input: HandoffExport,
    home: Option<&std::path::Path>,
    cx: &mut Cx<'_, R>,
) -> Result<HandoffOutput> {
    input.validate()?;
    let mut identity = identity::resolve_handoff(input.from.as_deref(), cx)?;
    identity.command_home = home.map(std::path::Path::to_owned);
    let agent = identity.agent.id.clone();
    let (since, _resume_head, cursor) = read::checkpoint(&agent, input.since.as_ref(), cx)?;
    let mut source_incomplete = false;

    let working = match receipt::working_state_get(agent.clone(), cx)?.value {
        Read::Present { value } if !value.text.is_empty() => WorkingNote::Present {
            text: clean(&value.text)?,
            clipped: false,
        },
        Read::Present { .. } | Read::Absent { .. } => WorkingNote::Absent,
        Read::Unknown { .. } | Read::Unreadable { .. } => {
            source_incomplete = true;
            WorkingNote::Unreadable
        }
    };

    let (decisions, decisions_incomplete) = active_decisions(cx)?;
    if decisions_incomplete {
        source_incomplete = true;
    }

    // Turns alone still make a handoff, so a summary that cannot be read is
    // told as a gap.
    let summary = last_summary(&identity, since.as_ref(), input.budget, cx);
    let (summary, summary_unread) = summary.map_or((None, true), |found| (found, false));
    let told = summary.is_some();
    let (turns, turns_incomplete) = committed_turns(&identity, since, told, input.budget, cx)?;
    if turns_incomplete || summary_unread {
        source_incomplete = true;
    }

    let mut draft = PacketDraft {
        identity,
        working,
        decisions,
        summary,
        turns,
        source_incomplete,
        truncated: false,
        budget: input.budget,
    };
    let budget = input.budget as usize;
    let text = packet::fit_handoff(
        &mut draft,
        budget,
        MAX_HANDOFF_BYTES as usize,
        PacketDraft::render,
        PacketDraft::reduce,
    )?;
    let bytes = text.len() as u64;
    let complete = draft.is_complete();
    Ok(HandoffOutput {
        agent: draft.identity.agent,
        session: draft.identity.session_id,
        text,
        bytes,
        cursor,
        complete,
    })
}

/// Exported text never carries a credential-shaped value.
fn clean(text: &str) -> Result<String> {
    Ok(se_types::redact::redact_credentials(text)?.into_owned())
}

/// The provider's newest summary, a third of the packet at most. The turns
/// leave it out, so it is not told twice.
fn last_summary<R: Snapshot>(
    identity: &identity::HandoffIdentity,
    since: Option<&se_store::StorePosition>,
    budget: u32,
    cx: &mut Cx<'_, R>,
) -> Result<Option<RecentTurn>> {
    let agent = &identity.agent.id;
    let transcript = crate::ops::transcript::read(agent, None, cx);
    if let Read::Unreadable { reason, .. } | Read::Unknown { what: reason } =
        &transcript.last_compaction
    {
        return Err(scope::unreadable("handoff summary", reason));
    }
    let news = |compacted: &crate::ops::transcript::Compacted| {
        since.is_none_or(|since| compacted.at.sequence() > since.sequence())
    };
    let Some(compacted) = transcript.compacted.filter(news) else {
        return Ok(None);
    };
    let Some((header, text)) = summary::find(agent, compacted, cx)? else {
        return Ok(None);
    };
    let command =
        identity.command(["history".into(), "--event".into(), header.event.to_string()])?;
    summary::turn(header, clean(&text)?, budget as usize / 3, command).map(Some)
}

/// The newest turns, oldest first, without a summary already `told`.
fn committed_turns<R: Snapshot>(
    identity: &identity::HandoffIdentity,
    since: Option<se_store::StorePosition>,
    told: bool,
    budget: u32,
    cx: &mut Cx<'_, R>,
) -> Result<(Vec<RecentTurn>, bool)> {
    let agent = &identity.agent.id;
    // Captured and published turns alike, newest first, without notice rows.
    let query = HistoryQuery {
        agent: Some(agent.clone()),
        session: None,
        kinds: vec![EventKind::SessionTurn, EventKind::SessionTurnPublished],
        families: Vec::new(),
        transcript: TranscriptFilter::Chat,
        since,
        direction: HistoryDirection::NewestFirst,
    };
    let page = cx
        .read
        .history(query, read::budget(TURN_LIMIT)?)
        .map_err(|e| store_error(&e))?;
    let mut incomplete = !page.window().complete();
    let mut turns = Vec::new();
    let mut events: Vec<_> = page.into_items().into_iter().rev().collect();
    super::conversation::as_said(&mut events);
    for event in events {
        let (target, text, role, harness) = match event.body {
            EventBody::SessionTurn {
                agent,
                text,
                role,
                provider,
                ..
            } => (
                agent,
                TurnText::stored(text),
                role,
                provider.id().to_owned(),
            ),
            EventBody::SessionTurnPublished { turn, body } => (
                turn.agent,
                body.map_or(TurnText::NoProse, TurnText::published),
                turn.role,
                turn.harness,
            ),
            _ => {
                return Err(scope::unreadable(
                    "handoff turns",
                    "the targeted turn read returned another kind",
                ));
            }
        };
        if target != *agent || event.header.scope != cx.admission.scope {
            return Err(scope::unreadable(
                "handoff turns",
                "the targeted read returned another agent or project",
            ));
        }
        let text = match text {
            TurnText::Present(text) => text,
            TurnText::NoProse => continue,
            TurnText::Unavailable => {
                incomplete = true;
                continue;
            }
        };
        let text = match role {
            Role::User if told && text.trim_start().starts_with(summary::OPENING) => continue,
            Role::User => abbreviate_notice(&text).unwrap_or(text),
            _ if super::conversation::silent(&harness, role, &text) => continue,
            _ => super::conversation::words(&harness, role, &text).to_owned(),
        };
        let command = identity.command([
            "history".into(),
            "--event".into(),
            event.header.event.to_string(),
        ])?;
        // Redact the whole text before keeping its start and end, so a cut
        // never splits a credential the redactor would otherwise match.
        let mut turn = RecentTurn::whole(event.header, role, clean(&text)?, command)?;
        turn.shrink(budget as usize);
        turns.push(turn);
    }
    Ok((turns, incomplete))
}

/// One turn's chat text as the handoff may use it.
enum TurnText {
    Present(String),
    /// A published turn without chat prose has no turn text to hand off.
    NoProse,
    /// Erased, or prose that is not the published JSON object.
    Unavailable,
}
impl TurnText {
    fn stored(text: StoredText) -> Self {
        match text {
            StoredText::Present(text) => Self::Present(text),
            StoredText::Erased { .. } => Self::Unavailable,
        }
    }
    /// A published turn's prose is one JSON object; its `text` is the chat.
    fn published(body: StoredText) -> Self {
        let StoredText::Present(doc) = body else {
            return Self::Unavailable;
        };
        match serde_json::from_str::<serde_json::Value>(&doc) {
            Ok(serde_json::Value::Object(mut prose)) => match prose.remove("text") {
                Some(serde_json::Value::String(text)) => Self::Present(text),
                None => Self::NoProse,
                Some(_) => Self::Unavailable,
            },
            _ => Self::Unavailable,
        }
    }
}

/// A StateEngine mail notice keeps its ID, its verified sender references and
/// anything appended after it, verbatim; the reply instructions are the same
/// in every notice and would spend the handoff budget. Any text that is not
/// exactly a rendered notice is kept whole.
fn abbreviate_notice(text: &str) -> Option<String> {
    let notice = crate::mail_notice::parse(text)?;
    Some(format!(
        "[StateEngine mail notice {}; senders: {}; standard reply instructions omitted]{}",
        notice.notice, notice.senders, notice.trailing
    ))
}

fn active_decisions<R: Snapshot>(cx: &mut Cx<'_, R>) -> Result<(Vec<ActiveDecision>, bool)> {
    let query = HistoryQuery {
        agent: None,
        session: None,
        kinds: Vec::new(),
        families: vec![HistoryFamily::Decisions],
        transcript: TranscriptFilter::All,
        since: None,
        direction: HistoryDirection::OldestFirst,
    };
    // A decision's state needs its whole history from the oldest event, so
    // replay page after page; past the bound the export says it is incomplete.
    let mut budget = read::budget(DECISION_LIMIT)?;
    let (mut events, mut incomplete, mut more) = (Vec::new(), false, None);
    for _ in 0..DECISION_PAGES {
        let page = cx
            .read
            .history(query.clone(), budget.clone())
            .map_err(|e| store_error(&e))?;
        more = page.next().cloned();
        incomplete |= page.window().fields().is_some_and(|f| f.unreadable > 0)
            || (more.is_none() && !page.window().complete());
        events.extend(page.into_items());
        let Some(next) = &more else { break };
        budget.page.after = Some(next.clone());
    }
    incomplete |= more.is_some();
    let mut entries: Vec<ActiveDecision> = Vec::new();
    for event in events {
        match event.body {
            EventBody::DecisionProposed {
                decision,
                key,
                statement,
                rationale,
                ..
            } => {
                let StoredText::Present(statement) = statement else {
                    incomplete = true;
                    continue;
                };
                let rationale = match rationale {
                    None => None,
                    Some(StoredText::Present(text)) => Some(clean(&text)?),
                    Some(_) => {
                        incomplete = true;
                        None
                    }
                };
                entries.push(ActiveDecision {
                    id: decision,
                    key: clean(&key)?,
                    statement: clean(&statement)?,
                    rationale,
                    active: false,
                });
            }
            EventBody::DecisionRatified { decision, .. } => {
                if let Some(entry) = entries.iter_mut().find(|item| item.id == decision) {
                    entry.active = true;
                }
            }
            EventBody::DecisionRejected { decision, .. }
            | EventBody::DecisionRetracted { decision, .. } => {
                if let Some(entry) = entries.iter_mut().find(|item| item.id == decision) {
                    entry.active = false;
                }
            }
            EventBody::DecisionSuperseded {
                prior, replacement, ..
            } => {
                if let Some(entry) = entries.iter_mut().find(|item| item.id == prior) {
                    entry.active = false;
                }
                if let Some(entry) = entries.iter_mut().find(|item| item.id == replacement) {
                    entry.active = true;
                }
            }
            _ => {}
        }
    }
    entries.retain(|item| item.active);
    Ok((entries, incomplete))
}
