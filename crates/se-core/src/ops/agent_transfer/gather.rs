//! An agent's conversations for its bundle: the newest turns that fit, read
//! back from the newest, with every turn left behind counted by why.
use super::{
    OmittedTurns,
    bundle::{
        Conversation, History, MAX_BUNDLE_SESSIONS, MAX_BUNDLE_TURNS, Nested, Published, Turn,
        encode,
    },
    counted,
    export::Redaction,
};
use crate::{commit::Cx, ops::receipt::event_time, scope, store_error::store_error};
use se_store::{
    EventBody, EventKind, HistoryDirection, HistoryQuery, SessionHarness, Snapshot, StoredEvent,
    StoredText, TranscriptFilter, published_turn::PublishedTurn,
};
use se_types::{AgentId, Result, SessionId};
use serde_json::{Map, Value};
use std::time::Duration;

/// Largest single turn a bundle holds, so one paste cannot displace a whole
/// conversation.
const MAX_TURN_BYTES: usize = 256 * 1024;
const PAGE_TURNS: u32 = 200;
/// A page always admits its newest turn whole.
const PAGE_BYTES: u32 = 2 * se_types::SESSION_TURN_MAX_TEXT_BYTES as u32;
/// Pages read before the rest counts as older; far beyond what fits.
const MAX_PAGES: usize = 64;
/// Room for the omission counts, which are only known at the end.
const COUNTS_BYTES: usize = 128;
/// Stands in for a conversation's place while its turn is measured: no real
/// place is longer.
const WIDEST_PLACE: usize = 999;

pub(super) struct Gathered {
    pub history: History,
    pub warnings: Vec<String>,
}

impl Gathered {
    /// Everything that fits in `room` bytes of the bundle.
    pub fn read<R: Snapshot>(
        agent: &AgentId,
        room: usize,
        redaction: &mut Redaction,
        cx: &mut Cx<'_, R>,
    ) -> Result<Self> {
        let total = cx
            .read
            .turn_total(agent.clone())
            .map_err(|error| store_error(&error))?;
        let mut gatherer = Gatherer {
            agent,
            room: room.saturating_sub(COUNTS_BYTES),
            sessions: Vec::new(),
            turns: Vec::new(),
            omitted: OmittedTurns::default(),
            unlinked: 0,
            redaction,
        };
        gatherer.fill(cx)?;
        gatherer.finish(total)
    }
}

/// Whether reading goes on past a turn.
enum Next {
    Continue,
    Full,
}

struct Known {
    id: SessionId,
    /// Where it was first recorded; conversations are listed in that order.
    first: u64,
    record: Conversation,
}

struct Gatherer<'a> {
    agent: &'a AgentId,
    room: usize,
    sessions: Vec<Known>,
    /// Newest first until finished.
    turns: Vec<Turn>,
    omitted: OmittedTurns,
    /// Nested turns whose parent conversation is not this agent's.
    unlinked: u64,
    redaction: &'a mut Redaction,
}

impl Gatherer<'_> {
    fn fill<R: Snapshot>(&mut self, cx: &mut Cx<'_, R>) -> Result<()> {
        let mut after = None;
        for _ in 0..MAX_PAGES {
            let query = HistoryQuery {
                agent: Some(self.agent.clone()),
                session: None,
                kinds: vec![EventKind::SessionTurn, EventKind::SessionTurnPublished],
                families: Vec::new(),
                transcript: TranscriptFilter::Chat,
                since: None,
                direction: HistoryDirection::NewestFirst,
            };
            let budget =
                se_store::read_budget(after, PAGE_TURNS, PAGE_BYTES, Duration::from_secs(2));
            let page = cx
                .read
                .history(query, budget)
                .map_err(|error| store_error(&error))?;
            let fields = page.window().fields().ok_or_else(|| {
                scope::unreadable("agent export history", "the page has no accounting")
            })?;
            self.omitted.unreadable = self.omitted.unreadable.saturating_add(fields.unreadable);
            after = page.next().cloned();
            for event in page.into_items() {
                if let Next::Full = self.take(event, cx)? {
                    return Ok(());
                }
            }
            if after.is_none() {
                return Ok(());
            }
        }
        Ok(())
    }

    fn take<R: Snapshot>(&mut self, event: StoredEvent, cx: &mut Cx<'_, R>) -> Result<Next> {
        // When it was said, as history shows it; not when it was captured.
        let at_us = event.header.occurred_at_us;
        let (session, parent, mut turn) = match event.body {
            EventBody::SessionTurn {
                agent,
                session,
                role,
                text,
                ..
            } => {
                self.own(&agent)?;
                let StoredText::Present(text) = text else {
                    self.omitted.erased += 1;
                    return Ok(Next::Continue);
                };
                let turn = Turn {
                    session: WIDEST_PLACE,
                    at_us,
                    role: role.as_str().into(),
                    text: Some(self.redaction.clean(text)?),
                    published: None,
                };
                (session, None, turn)
            }
            EventBody::SessionTurnPublished { turn, body } => {
                self.own(&turn.agent)?;
                let prose = match body {
                    Some(StoredText::Present(text)) => Some(prose(&text)?),
                    Some(StoredText::Erased { .. }) => {
                        self.omitted.erased += 1;
                        return Ok(Next::Continue);
                    }
                    None => None,
                };
                let (session, parent) = (
                    turn.session.clone(),
                    turn.nesting
                        .as_ref()
                        .map(|nesting| nesting.parent_session.clone()),
                );
                (session, parent, self.published(turn, prose, at_us)?)
            }
            _ => {
                return Err(scope::unreadable(
                    "agent export history",
                    "the turn read returned another kind",
                ));
            }
        };
        let size = size(&turn)?;
        if size > MAX_TURN_BYTES {
            self.omitted.oversized += 1;
            return Ok(Next::Continue);
        }
        if self.turns.len() == MAX_BUNDLE_TURNS || size > self.room {
            return Ok(Next::Full);
        }
        let Some(place) = self.conversation(&session, cx)? else {
            return Ok(Next::Full);
        };
        turn.session = place;
        if let Some(published) = turn.published.as_mut()
            && let Some(nested) = published.nested.as_mut()
            && let Some(parent) = parent
        {
            match self.parent(&parent, cx)? {
                Some(parent) => nested.parent = parent,
                None => {
                    published.nested = None;
                    self.unlinked += 1;
                }
            }
        }
        // The conversation may have taken the room this turn needed.
        if size > self.room {
            return Ok(Next::Full);
        }
        self.room -= size;
        self.turns.push(turn);
        Ok(Next::Continue)
    }

    fn own(&self, agent: &AgentId) -> Result<()> {
        if agent == self.agent {
            return Ok(());
        }
        Err(scope::unreadable(
            "agent export history",
            "the turn read returned another agent",
        ))
    }

    fn published(
        &mut self,
        turn: PublishedTurn,
        prose: Option<Map<String, Value>>,
        at_us: i64,
    ) -> Result<Turn> {
        let before = self.redaction.changed;
        let prose = prose
            .map(|prose| {
                prose
                    .into_iter()
                    .map(|(name, value)| Ok((name, self.cleaned(value)?)))
                    .collect::<Result<Map<_, _>>>()
            })
            .transpose()?;
        // A digest of the original text would no longer describe this one.
        let intact = self.redaction.changed == before;
        Ok(Turn {
            session: WIDEST_PLACE,
            at_us,
            role: turn.role.as_str().into(),
            text: None,
            published: Some(Box::new(Published {
                conversation: turn.conversation,
                harness: turn.harness,
                model_provider: turn.model_provider,
                model: turn.model,
                turn: turn.vendor_turn,
                occurred_at_us: turn.occurred_at_us,
                prose,
                omitted_bytes: turn.body_omitted_bytes,
                content_sha256: turn
                    .content_sha256
                    .filter(|_| intact)
                    .map(|digest| se_types::hex_lower(&digest)),
                usage: turn.usage,
                diff: turn.diff,
                nested: turn.nesting.map(|nesting| Nested {
                    parent: WIDEST_PLACE,
                    agent: nesting.nested_agent,
                    depth: nesting.depth,
                }),
            })),
        })
    }

    fn cleaned(&mut self, value: Value) -> Result<Value> {
        Ok(match value {
            Value::String(text) => Value::String(self.redaction.clean(text)?),
            Value::Array(items) => Value::Array(
                items
                    .into_iter()
                    .map(|item| self.cleaned(item))
                    .collect::<Result<_>>()?,
            ),
            Value::Object(fields) => Value::Object(
                fields
                    .into_iter()
                    .map(|(name, item)| Ok((name, self.cleaned(item)?)))
                    .collect::<Result<_>>()?,
            ),
            value @ (Value::Null | Value::Bool(_) | Value::Number(_)) => value,
        })
    }

    /// The place of a turn's own conversation; `None` when it no longer fits.
    fn conversation<R: Snapshot>(
        &mut self,
        id: &SessionId,
        cx: &mut Cx<'_, R>,
    ) -> Result<Option<usize>> {
        if let Some(place) = self.place(id) {
            return Ok(Some(place));
        }
        let known = known(self.agent, id, cx)?.ok_or_else(|| {
            scope::unreadable(
                "agent export history",
                "a turn's conversation belongs to another agent",
            )
        })?;
        self.admit(known)
    }

    /// The place of the conversation a nested turn ran under; `None` when it
    /// is another agent's or no longer fits.
    fn parent<R: Snapshot>(&mut self, id: &SessionId, cx: &mut Cx<'_, R>) -> Result<Option<usize>> {
        if let Some(place) = self.place(id) {
            return Ok(Some(place));
        }
        match known(self.agent, id, cx)? {
            Some(known) => self.admit(known),
            None => Ok(None),
        }
    }

    fn place(&self, id: &SessionId) -> Option<usize> {
        self.sessions.iter().position(|known| known.id == *id)
    }

    fn admit(&mut self, known: Known) -> Result<Option<usize>> {
        let size = size(&known.record)?;
        if self.sessions.len() == MAX_BUNDLE_SESSIONS || size > self.room {
            return Ok(None);
        }
        self.room -= size;
        self.sessions.push(known);
        Ok(Some(self.sessions.len() - 1))
    }

    fn finish(self, total: u64) -> Result<Gathered> {
        let Self {
            sessions,
            mut turns,
            mut omitted,
            unlinked,
            ..
        } = self;
        let mut order: Vec<usize> = (0..sessions.len()).collect();
        order.sort_by_key(|at| sessions.get(*at).map(|known| known.first));
        let place = |found: usize| {
            order.iter().position(|at| *at == found).ok_or_else(|| {
                scope::unreadable("agent export history", "a turn names no conversation")
            })
        };
        for turn in &mut turns {
            turn.session = place(turn.session)?;
            if let Some(nested) = turn
                .published
                .as_mut()
                .and_then(|published| published.nested.as_mut())
            {
                nested.parent = place(nested.parent)?;
            }
        }
        turns.reverse();
        let mut listed = sessions;
        listed.sort_by_key(|known| known.first);
        let read = (turns.len() as u64).saturating_add(omitted.total());
        omitted.older = total.saturating_sub(read);
        let mut warnings = Vec::new();
        if omitted.total() > 0 {
            warnings.push(format!(
                "{} not in this bundle: {} older than what fits, {} too large, {} erased, {} unreadable. They stay readable in this home.",
                counted(omitted.total(), "turn is", "turns are"),
                omitted.older,
                omitted.oversized,
                omitted.erased,
                omitted.unreadable
            ));
        }
        if unlinked > 0 {
            warnings.push(format!(
                "{} the link to a parent conversation that is not in this bundle.",
                counted(unlinked, "nested turn loses", "nested turns lose")
            ));
        }
        Ok(Gathered {
            history: History {
                sessions: listed.into_iter().map(|known| known.record).collect(),
                turns,
                omitted,
            },
            warnings,
        })
    }
}

/// Bytes an entry takes in its list: the comma after it takes the place of
/// the encoded line's end.
fn size(entry: &impl serde::Serialize) -> Result<usize> {
    encode(entry).map(|bytes| bytes.len())
}

fn prose(text: &str) -> Result<Map<String, Value>> {
    serde_json::from_str(text)
        .map_err(|_| scope::unreadable("published turn", "its stored text is not one JSON object"))
}

/// What a bundle says about conversation `id`; `None` when it is not `agent`'s.
fn known<R: Snapshot>(
    agent: &AgentId,
    id: &SessionId,
    cx: &mut Cx<'_, R>,
) -> Result<Option<Known>> {
    let saved = scope::require_present(
        cx.read
            .session(id.clone())
            .map_err(|error| store_error(&error))?,
        "saved conversation",
        "Restore access to this agent's conversations, then export it again.",
    )?;
    let first = saved.original.as_deref().unwrap_or(&saved.current);
    let EventBody::SessionPrepared {
        agent: owner,
        provider,
        harness,
        ..
    } = &first.body
    else {
        return Err(scope::unreadable(
            "saved conversation",
            "its original record is unavailable",
        ));
    };
    if owner != agent {
        return Ok(None);
    }
    let ended = matches!(
        saved.current.body,
        EventBody::SessionEnded { .. } | EventBody::SessionRevoked { .. }
    );
    Ok(Some(Known {
        id: id.clone(),
        first: first.position.sequence(),
        record: Conversation {
            id: id.to_string(),
            provider: provider.id().into(),
            harness: match harness {
                SessionHarness::Recorded(harness) => harness.clone(),
                SessionHarness::Unrecorded => None,
            },
            started_at_us: event_time(first),
            ended_at_us: ended.then(|| event_time(&saved.current)),
        },
    }))
}
