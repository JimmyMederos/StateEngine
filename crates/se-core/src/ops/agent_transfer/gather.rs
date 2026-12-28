//! An agent's conversations for its bundle: the newest turns that fit, read
//! back from the newest, with every turn left behind counted by why.
use super::{
    OmittedTurns,
    bundle::{
        Conversation, History, MAX_BUNDLE_SESSIONS, MAX_BUNDLE_TURNS, Nested, ProseDecision,
        Published, PublishedProse, Turn, encode,
    },
    counted,
    export::Redaction,
};
use crate::{
    commit::Cx,
    ops::{publish_turn, receipt::event_time},
    scope,
    store_error::store_error,
};
use se_store::{
    EventBody, EventKind, HistoryDirection, HistoryQuery, Role, SessionHarness, Snapshot,
    StoredEvent, StoredText, TranscriptFilter, published_turn::PublishedTurn,
};
use se_types::{AgentId, Result, SessionId};
use std::{collections::HashSet, time::Duration};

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
            published_keys: HashSet::new(),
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

/// What became of one turn.
enum Taken {
    Kept,
    /// Counted as omitted; an older one may still fit.
    Left,
    Full,
}

/// A stored turn, captured by StateEngine or published by its harness.
enum Recorded {
    Captured {
        agent: AgentId,
        session: SessionId,
        role: Role,
        text: StoredText,
    },
    Published {
        turn: Box<PublishedTurn>,
        body: Option<StoredText>,
    },
}
impl Recorded {
    fn agent(&self) -> &AgentId {
        match self {
            Self::Captured { agent, .. } => agent,
            Self::Published { turn, .. } => &turn.agent,
        }
    }
}

/// The turn an event records; `None` for every other kind.
fn recorded(body: EventBody<StoredText>) -> Option<Recorded> {
    use EventBody::*;
    match body {
        SessionTurn {
            agent,
            session,
            role,
            text,
            ..
        } => Some(Recorded::Captured {
            agent,
            session,
            role,
            text,
        }),
        SessionTurnPublished { turn, body } => Some(Recorded::Published {
            turn: Box::new(turn),
            body,
        }),
        SessionPrepared { .. }
        | SessionActivated { .. }
        | SessionEnded { .. }
        | SessionRevoked { .. }
        | RemoteSecurity { .. }
        | RemoteMessageAttributed { .. }
        | RemoteLaunchAttributed { .. }
        | RemoteDelegateAttributed { .. }
        | RemoteMailboxRecorded { .. }
        | ProjectCaptainChanged { .. }
        | CoordinationHomeCreated { .. }
        | ChiefDesignated { .. }
        | ProjectAttached { .. }
        | ProjectAttachmentRevoked { .. }
        | ChiefDirectiveRouted { .. }
        | AssignmentOpened { .. }
        | AssignmentTransitioned { .. }
        | CaptainMessageRouted { .. }
        | ProjectRegistered { .. }
        | ProjectUpdated { .. }
        | ProjectMoved { .. }
        | ProjectRemoved { .. }
        | PrincipalRegistered { .. }
        | PrincipalRenamed { .. }
        | PrincipalRoleUpdated { .. }
        | AgentRetired { .. }
        | AgentMoved { .. }
        | AliasImported { .. }
        | ProfileSaved { .. }
        | GrantRecorded { .. }
        | CredentialIssued { .. }
        | CredentialActivated { .. }
        | CredentialRevoked { .. }
        | CredentialRotated { .. }
        | MessageSent { .. }
        | WorkMessageSent { .. }
        | MessageDelivered { .. }
        | MessageRead { .. }
        | MessageDismissed { .. }
        | MessageSuperseded { .. }
        | DecisionProposed { .. }
        | DecisionRatified { .. }
        | DecisionRejected { .. }
        | DecisionRetracted { .. }
        | DecisionSuperseded { .. }
        | CaptureSource { .. }
        | CaptureProgress { .. }
        | CaptureFailed { .. }
        | CaptureVerified { .. }
        | CaptureSuppressed { .. }
        | ProcessRegistered { .. }
        | ProcessTransition { .. }
        | WorkingStateSet { .. }
        | CursorRecorded { .. }
        | CursorAcknowledged { .. }
        | EffectRequested { .. }
        | EffectOffered { .. }
        | EffectSettled { .. }
        | IntegrationRecorded { .. }
        | ChannelRecorded { .. }
        | RuntimeOwnerEstablished { .. }
        | RuntimeHandoverRecorded { .. }
        | BackupRecorded { .. }
        | ImportStarted { .. }
        | ImportProgress { .. }
        | ImportFinished { .. }
        | ImportUnreadable { .. }
        | LegacyRetained { .. }
        | TurnErased { .. }
        | MessageErased { .. }
        | ErasureRequested { .. }
        | ErasureCompleted { .. }
        | RecoveryRecorded { .. } => None,
    }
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
    published_keys: HashSet<(SessionId, String, String)>,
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

    /// Adds a turn, or leaves everything as it was before it: a conversation
    /// taken in for a turn that then does not fit goes out again with it, and
    /// only texts of turns in the bundle count as redacted.
    fn take<R: Snapshot>(&mut self, event: StoredEvent, cx: &mut Cx<'_, R>) -> Result<Next> {
        let sessions = self.sessions.len();
        let (room, unlinked, redaction) = (self.room, self.unlinked, *self.redaction);
        let taken = self.try_take(event, cx)?;
        let next = match taken {
            Taken::Kept => return Ok(Next::Continue),
            Taken::Left => Next::Continue,
            Taken::Full => Next::Full,
        };
        self.sessions.truncate(sessions);
        (self.room, self.unlinked) = (room, unlinked);
        *self.redaction = redaction;
        Ok(next)
    }

    fn try_take<R: Snapshot>(&mut self, event: StoredEvent, cx: &mut Cx<'_, R>) -> Result<Taken> {
        // When it was said, as history shows it; not when it was captured.
        let at_us = event.header.occurred_at_us;
        let recorded = recorded(event.body).ok_or_else(|| {
            scope::unreadable(
                "agent export history",
                "the turn read returned another kind",
            )
        })?;
        self.own(recorded.agent())?;
        let (session, parent, mut turn) = match recorded {
            Recorded::Captured {
                session,
                role,
                text,
                ..
            } => {
                let StoredText::Present(text) = text else {
                    self.omitted.erased += 1;
                    return Ok(Taken::Left);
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
            Recorded::Published { turn, body } => {
                let prose = match body {
                    Some(StoredText::Present(text)) => Some(prose(&text)?),
                    Some(StoredText::Erased { .. }) => {
                        self.omitted.erased += 1;
                        return Ok(Taken::Left);
                    }
                    None => None,
                };
                let session = turn.session.clone();
                let parent = turn
                    .nesting
                    .as_ref()
                    .map(|nesting| nesting.parent_session.clone());
                match self.published(*turn, prose, at_us)? {
                    Some(turn) => (session, parent, turn),
                    None => {
                        self.omitted.oversized += 1;
                        return Ok(Taken::Left);
                    }
                }
            }
        };
        let size = size(&turn)?;
        if size > MAX_TURN_BYTES {
            self.omitted.oversized += 1;
            return Ok(Taken::Left);
        }
        if self.turns.len() == MAX_BUNDLE_TURNS || size > self.room {
            return Ok(Taken::Full);
        }
        let Some(place) = self.conversation(&session, cx)? else {
            return Ok(Taken::Full);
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
        // The conversations may have taken the room this turn needed.
        if size > self.room {
            return Ok(Taken::Full);
        }
        self.room -= size;
        if let Some(published) = &turn.published {
            self.published_keys.insert((
                session,
                published.harness.clone(),
                published.turn.clone(),
            ));
        }
        self.turns.push(turn);
        Ok(Taken::Kept)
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

    /// A published turn as the bundle holds it; `None` when its decision and
    /// paths no longer fit what an import accepts.
    fn published(
        &mut self,
        turn: PublishedTurn,
        prose: Option<PublishedProse>,
        at_us: i64,
    ) -> Result<Option<Turn>> {
        use publish_turn::{
            MAX_CONVERSATION_BYTES, MAX_HARNESS_BYTES, MAX_MODEL_BYTES, MAX_MODEL_PROVIDER_BYTES,
            MAX_NESTED_AGENT_BYTES,
        };
        let before = self.redaction.changed;
        let text = match prose.as_ref().and_then(|prose| prose.text.clone()) {
            Some(text) => Some(self.redaction.clean(text)?),
            None => None,
        };
        // A digest of the original text would no longer describe this one.
        let intact = self.redaction.changed == before;
        let prose = prose.map(|prose| self.metadata(prose, text)).transpose()?;
        if prose.as_ref().is_some_and(|prose| !fits(prose)) {
            return Ok(None);
        }
        let redaction = &mut *self.redaction;
        let harness = redaction.clean_within(turn.harness, MAX_HARNESS_BYTES)?;
        let before = redaction.changed;
        let mut vendor_turn = redaction.clean(turn.vendor_turn)?;
        // One conversation cannot hold two turns with the same ID. Redaction
        // can merge harness names too. Check even generated IDs against real
        // ones before measuring the turn, and reserve only keys we keep.
        let mut ordinal = self.turns.len();
        if redaction.changed != before {
            vendor_turn = format!("[redacted] turn {ordinal}");
        }
        let mut key = (turn.session, harness, vendor_turn);
        while self.published_keys.contains(&key) {
            ordinal += 1;
            key.2 = format!("[redacted] turn {ordinal}");
        }
        let (_, harness, vendor_turn) = key;
        let nested = turn
            .nesting
            .map(|nesting| {
                Ok::<_, se_types::SeError>(Nested {
                    parent: WIDEST_PLACE,
                    agent: redaction.clean_within(nesting.nested_agent, MAX_NESTED_AGENT_BYTES)?,
                    depth: nesting.depth,
                })
            })
            .transpose()?;
        Ok(Some(Turn {
            session: WIDEST_PLACE,
            at_us,
            role: turn.role.as_str().into(),
            text: None,
            published: Some(Box::new(Published {
                conversation: redaction.clean_within(turn.conversation, MAX_CONVERSATION_BYTES)?,
                harness,
                model_provider: redaction
                    .clean_within(turn.model_provider, MAX_MODEL_PROVIDER_BYTES)?,
                model: redaction.clean_within(turn.model, MAX_MODEL_BYTES)?,
                turn: vendor_turn,
                occurred_at_us: turn.occurred_at_us,
                prose,
                omitted_bytes: turn.body_omitted_bytes,
                content_sha256: turn
                    .content_sha256
                    .filter(|_| intact)
                    .map(|digest| se_types::hex_lower(&digest)),
                usage: turn.usage,
                diff: turn.diff,
                nested,
            })),
        }))
    }

    /// The decision and paths beside an already cleaned `text`.
    fn metadata(&mut self, prose: PublishedProse, text: Option<String>) -> Result<PublishedProse> {
        use publish_turn::{MAX_PATH_BYTES, MAX_RATIONALE_BYTES, MAX_SCOPE_BYTES, MAX_TITLE_BYTES};
        let redaction = &mut *self.redaction;
        let decision = prose
            .decision
            .map(|decision| {
                Ok::<_, se_types::SeError>(ProseDecision {
                    title: redaction.clean_within(decision.title, MAX_TITLE_BYTES)?,
                    rationale: redaction.clean_within(decision.rationale, MAX_RATIONALE_BYTES)?,
                    scope: redaction.clean_within(decision.scope, MAX_SCOPE_BYTES)?,
                })
            })
            .transpose()?;
        let paths = prose
            .paths
            .into_iter()
            .map(|path| redaction.clean_within(path, MAX_PATH_BYTES))
            .collect::<Result<_>>()?;
        Ok(PublishedProse {
            decision,
            paths,
            text,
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

    fn admit(&mut self, mut known: Known) -> Result<Option<usize>> {
        if let Some(harness) = known.record.harness.take() {
            // What a redacted harness name leaves is not a harness name.
            let before = self.redaction.changed;
            let harness = self.redaction.clean(harness)?;
            known.record.harness = (self.redaction.changed == before).then_some(harness);
        }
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
            let left = if omitted.older + omitted.oversized > 0 {
                " The older and the too large ones stay readable in this home."
            } else {
                ""
            };
            warnings.push(format!(
                "{} not in this bundle: {} older than what fits, {} too large, {} erased, {} unreadable.{left}",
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

fn prose(text: &str) -> Result<PublishedProse> {
    serde_json::from_str(text)
        .map_err(|_| scope::unreadable("published turn", "its stored text is not one prose object"))
}

/// Whether an import could store this prose again.
fn fits(prose: &PublishedProse) -> bool {
    let decision = prose.decision.clone().map(Into::into);
    publish_turn::Prose {
        decision: decision.as_ref(),
        paths: &prose.paths,
        text: prose.text.as_deref(),
    }
    .document()
    .is_ok()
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
