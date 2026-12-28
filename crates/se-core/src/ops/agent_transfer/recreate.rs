//! A bundle's conversations as this home's history: every one already ended,
//! with its original times and speakers, and nothing a launch could resume.
use super::{
    UnsupportedField,
    bundle::{Conversation, History, MAX_BUNDLE_SESSIONS, MAX_BUNDLE_TURNS, Published, Turn},
};
use crate::{
    commit::Cx,
    dispatch::Kernel,
    ops::{
        inputs::{Validate as _, bounded},
        process_commit::{revision, session_credential_id},
        publish_turn::{
            MAX_OCCURRED_AT_US, PublishTurnRequest, PublishedDiff, PublishedModel,
            PublishedNesting, PublishedRole, PublishedUsage,
        },
    },
    scope,
    store_error::store_error,
};
use se_store::{
    Actor, Consent, Door, EventBody, Expected, InputText, NewEvent, Provider, RecordId,
    RecordIdentity as _, Role, SessionHarness, Snapshot, SourceEvidence,
    published_turn::{PublishedTurn, TurnNesting},
};
use se_types::{AgentId, Result, SeError, SessionId, terminal};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub(super) struct Recreated {
    pub events: Vec<NewEvent>,
    pub sessions: u64,
    pub turns: u64,
    pub skipped: Vec<UnsupportedField>,
}

/// One conversation as recreated here.
struct Placed {
    session: SessionId,
    provider: Provider,
    source: RecordId,
    /// Captured turns so far, and the last of them.
    captured: u64,
    last: Option<RecordId>,
}

struct Recreator<'a, 'c, R: Snapshot> {
    kernel: &'a Kernel,
    cx: &'a Cx<'c, R>,
    agent: &'a AgentId,
    seed: [u8; 16],
    events: Vec<NewEvent>,
    turns: u64,
    skipped: BTreeMap<(&'static str, String), u64>,
}

impl Recreated {
    pub fn new<R: Snapshot>(
        kernel: &Kernel,
        agent: &AgentId,
        history: History,
        cx: &Cx<'_, R>,
    ) -> Result<Self> {
        if history.sessions.len() > MAX_BUNDLE_SESSIONS || history.turns.len() > MAX_BUNDLE_TURNS {
            return Err(SeError::invalid(
                "agent bundle history",
                "at most 200 conversations and 2000 turns",
            ));
        }
        let mut recreator = Recreator {
            kernel,
            cx,
            agent,
            seed: agent
                .canonical_bytes()?
                .ok_or_else(|| scope::unreadable("agent import", "noncanonical allocation"))?,
            events: Vec::new(),
            turns: 0,
            skipped: BTreeMap::new(),
        };
        // Every conversation is prepared and ended before any turn, so turns
        // keep the bundle's order even where conversations overlapped.
        let mut placed = Vec::with_capacity(history.sessions.len());
        for (at, conversation) in history.sessions.into_iter().enumerate() {
            let captured = history
                .turns
                .iter()
                .any(|turn| turn.session == at && turn.text.is_some());
            placed.push(recreator.conversation(at, conversation, captured)?);
        }
        for (at, turn) in history.turns.into_iter().enumerate() {
            recreator.turn(at, turn, &mut placed)?;
        }
        for placed in placed.iter().flatten() {
            recreator.progress(placed)?;
        }
        Ok(Self {
            sessions: placed.iter().flatten().count() as u64,
            turns: recreator.turns,
            events: recreator.events,
            skipped: recreator
                .skipped
                .into_iter()
                .map(|((path, reason), count)| UnsupportedField {
                    path: path.into(),
                    reason,
                    count,
                })
                .collect(),
        })
    }
}

impl<R: Snapshot> Recreator<'_, '_, R> {
    fn conversation(
        &mut self,
        at: usize,
        conversation: Conversation,
        captured: bool,
    ) -> Result<Option<Placed>> {
        let Some(provider) = Provider::from_id(&conversation.provider) else {
            self.skip(
                "history.sessions[]",
                format!(
                    "this version of StateEngine does not know the provider `{}`",
                    terminal::preview_line(&conversation.provider, 64, "…")
                ),
            );
            return Ok(None);
        };
        if let Some(harness) = &conversation.harness {
            se_config::config_policy::harness::validate_name(harness)?;
        }
        let started = recorded_time(
            "history.sessions[].started_at_us",
            conversation.started_at_us,
        )?;
        let ended = match conversation.ended_at_us {
            Some(ended) => recorded_time("history.sessions[].ended_at_us", ended)?,
            None => started,
        };
        let (time, random) = se_store::derived_parts(self.seed, format!("session {at}").as_bytes());
        let session = SessionId::from_parts(time, random)?;
        let source = session_credential_id(&session, "capture-source")?;
        self.said(
            &session,
            started,
            EventBody::SessionPrepared {
                session: session.clone(),
                agent: self.agent.clone(),
                provider,
                harness: SessionHarness::Recorded(conversation.harness),
                surface: None,
                // The provider's own conversation stayed behind, so there is
                // nothing here a launch could reopen.
                native_ref: String::new(),
                consent: Consent::Capture,
                generation: self.cx.admission.generation,
                expected: Expected::Absent,
            },
        )?;
        if captured {
            self.said(
                &session,
                started,
                EventBody::CaptureSource {
                    source,
                    session: session.clone(),
                    consent: Consent::Capture,
                    native_ref: IMPORTED_SOURCE.into(),
                    incarnation: incarnation(&session),
                    expected: Expected::Absent,
                },
            )?;
        }
        self.said(
            &session,
            ended,
            EventBody::SessionEnded {
                session: session.clone(),
                expected: revision(1)?,
                reason: InputText::Inline("imported from another data home".into()),
                final_turn: None,
                final_cursor: None,
            },
        )?;
        Ok(Some(Placed {
            session,
            provider,
            source,
            captured: 0,
            last: None,
        }))
    }

    fn turn(&mut self, at: usize, turn: Turn, placed: &mut [Option<Placed>]) -> Result<()> {
        if turn.session >= placed.len() {
            return Err(SeError::invalid(
                "agent bundle history.turns[].session",
                "the place of a conversation in history.sessions",
            ));
        }
        let at_us = recorded_time("history.turns[].at_us", turn.at_us)?;
        let Some(role) = role(&turn.role) else {
            self.skip(
                "history.turns[]",
                format!(
                    "this version of StateEngine does not know the speaker `{}`",
                    terminal::preview_line(&turn.role, 64, "…")
                ),
            );
            return Ok(());
        };
        let nested = match turn.published.as_ref().and_then(|it| it.nested.as_ref()) {
            Some(nested) => Some(
                placed
                    .get(nested.parent)
                    .ok_or_else(|| {
                        SeError::invalid(
                            "agent bundle history.turns[].published.nested.parent",
                            "the place of a conversation in history.sessions",
                        )
                    })?
                    .as_ref()
                    .map(|parent| parent.session.clone()),
            ),
            None => None,
        };
        let Some(home) = placed.get_mut(turn.session).and_then(Option::as_mut) else {
            self.skip(
                "history.turns[]",
                "its conversation could not be kept".into(),
            );
            return Ok(());
        };
        match (turn.text, turn.published) {
            (Some(text), None) if matches!(role, Role::User | Role::Assistant) => {
                self.captured(at, at_us, role, text, home)?;
            }
            // Public history reads captured turns of these two speakers only.
            (Some(_), None) => {
                self.skip(
                    "history.turns[]",
                    "a captured turn speaks for a user or an assistant".into(),
                );
                return Ok(());
            }
            (None, Some(published)) => {
                let session = home.session.clone();
                if !self.published(at_us, role, *published, nested, &session)? {
                    return Ok(());
                }
            }
            (Some(_), Some(_)) | (None, None) => {
                self.skip(
                    "history.turns[]",
                    "a turn needs either `text` or `published`".into(),
                );
                return Ok(());
            }
        }
        self.turns += 1;
        Ok(())
    }

    fn captured(
        &mut self,
        at: usize,
        at_us: i64,
        role: Role,
        text: String,
        home: &mut Placed,
    ) -> Result<()> {
        bounded(
            "agent bundle history.turns[].text",
            &text,
            se_types::SESSION_TURN_MAX_TEXT_BYTES,
            true,
        )?;
        let (time, random) = se_store::derived_parts(self.seed, format!("turn {at}").as_bytes());
        let turn = RecordId::from_parts(time, random).map_err(|error| store_error(&error))?;
        let body = EventBody::SessionTurn {
            turn,
            agent: self.agent.clone(),
            session: home.session.clone(),
            provider: home.provider,
            vendor_ref: format!("import:{at}"),
            role,
            evidence: SourceEvidence {
                path: None,
                incarnation: incarnation(&home.session),
                offset: home.captured,
                length: 1,
                sha256: Some(Sha256::digest(text.as_bytes()).into()),
            },
            text: InputText::Inline(text),
        };
        self.said(&home.session.clone(), at_us, body)?;
        home.captured += 1;
        home.last = Some(turn);
        Ok(())
    }

    /// Whether the turn was kept. `nested` is the parent conversation here, if
    /// the turn has one: inside, `None` when that one could not be kept.
    fn published(
        &mut self,
        at_us: i64,
        role: Role,
        mut published: Published,
        nested: Option<Option<SessionId>>,
        session: &SessionId,
    ) -> Result<bool> {
        let nesting = match (published.nested.take(), nested) {
            (Some(nested), Some(Some(parent_session))) => Some(TurnNesting {
                parent_session,
                nested_agent: nested.agent,
                depth: nested.depth,
            }),
            (Some(_), Some(None)) => {
                self.skip(
                    "history.turns[].published.nested",
                    "its parent conversation could not be kept".into(),
                );
                None
            }
            (Some(_), None) | (None, _) => None,
        };
        let Some(role) = published_role(role) else {
            self.skip(
                "history.turns[]",
                "a published turn speaks for a user, an assistant or a tool".into(),
            );
            return Ok(false);
        };
        let (turn, body) = published_turn(self.agent, session, role, published, nesting)?;
        let mut event = self.event(
            at_us,
            EventBody::SessionTurnPublished {
                turn,
                body: body.map(InputText::Inline),
            },
        )?;
        event.header.actor = self.cx.admission.actor.clone();
        self.events.push(event);
        Ok(true)
    }

    /// The cursor after a conversation's last captured turn: nothing of it is
    /// left to read.
    fn progress(&mut self, placed: &Placed) -> Result<()> {
        let Some(last_turn) = placed.last else {
            return Ok(());
        };
        let now = self.kernel.facts()?.occurred_at_us;
        self.said(
            &placed.session,
            now,
            EventBody::CaptureProgress {
                source: placed.source,
                expected: revision(1)?,
                incarnation: incarnation(&placed.session),
                old_offset: 0,
                new_offset: placed.captured,
                last_turn,
                replay_evidence: None,
            },
        )
    }

    fn event(&self, at_us: i64, body: EventBody<InputText>) -> Result<NewEvent> {
        let mut event = self.kernel.event(body, self.cx)?;
        event.header.door = Door::Import;
        event.header.occurred_at_us = at_us;
        Ok(event)
    }

    /// Something the agent itself did in `session`, back then.
    fn said(&mut self, session: &SessionId, at_us: i64, body: EventBody<InputText>) -> Result<()> {
        let mut event = self.event(at_us, body)?;
        event.header.actor = Actor::Agent(self.agent.clone());
        event.header.session = Some(session.clone());
        self.events.push(event);
        Ok(())
    }

    fn skip(&mut self, path: &'static str, reason: String) {
        *self.skipped.entry((path, reason)).or_default() += 1;
    }
}

/// Names no file: an imported conversation has none here.
const IMPORTED_SOURCE: &str = "imported from another data home";

fn incarnation(session: &SessionId) -> Vec<u8> {
    format!("import {session}").into_bytes()
}

fn role(name: &str) -> Option<Role> {
    [Role::System, Role::User, Role::Assistant, Role::Tool]
        .into_iter()
        .find(|role| role.as_str() == name)
}

/// A time every platform's clock can show.
pub(super) fn recorded_time(field: &str, at_us: i64) -> Result<i64> {
    if (0..=MAX_OCCURRED_AT_US).contains(&at_us) {
        return Ok(at_us);
    }
    Err(SeError::invalid(
        &format!("agent bundle {field}"),
        "Unix microseconds from 0 through the end of year 9999",
    ))
}

fn published_role(role: Role) -> Option<PublishedRole> {
    match role {
        Role::User => Some(PublishedRole::User),
        Role::Assistant => Some(PublishedRole::Assistant),
        Role::Tool => Some(PublishedRole::Tool),
        Role::System => None,
    }
}

/// A published turn under its new identities, with the one text it stores.
/// Its fields obey the same bounds as when a harness publishes one.
fn published_turn(
    agent: &AgentId,
    session: &SessionId,
    role: PublishedRole,
    published: Published,
    nesting: Option<TurnNesting>,
) -> Result<(PublishedTurn, Option<String>)> {
    let text = published
        .prose
        .as_ref()
        .and_then(|prose| prose.get("text"))
        .and_then(serde_json::Value::as_str);
    let digest = text.map(|text| se_types::hex_lower(&Sha256::digest(text.as_bytes())));
    let request = PublishTurnRequest {
        idempotency_key: "agent-import".parse()?,
        target_agent_id: Some(agent.clone()),
        session_id: Some(session.clone()),
        conversation_id: published.conversation,
        harness: published.harness,
        model: PublishedModel {
            provider: published.model_provider,
            model: published.model,
        },
        vendor_turn_id: published.turn,
        occurred_at_us: published.occurred_at_us,
        role,
        body_text: None,
        body_omitted_bytes: published.omitted_bytes,
        content_sha256: published
            .content_sha256
            .clone()
            .unwrap_or_else(|| "0".repeat(64)),
        usage: published.usage.as_ref().map(|usage| PublishedUsage {
            input_tokens: usage.input_tokens,
            output_tokens: usage.output_tokens,
            cache_read_tokens: usage.cache_read_tokens,
            cache_write_tokens: usage.cache_write_tokens,
            cost_usd: usage.cost_usd,
        }),
        diff_summary: published.diff.map(|diff| PublishedDiff {
            files_changed: diff.files_changed,
            insertions: diff.insertions,
            deletions: diff.deletions,
            paths: Vec::new(),
        }),
        decision: None,
        nesting: nesting.map(|nesting| PublishedNesting {
            parent_session_id: nesting.parent_session,
            nested_agent_id: nesting.nested_agent,
            depth: nesting.depth,
        }),
    };
    request.validate()?;
    let verified = published.omitted_bytes == 0
        && published.content_sha256.is_some()
        && published.content_sha256 == digest;
    let body = published
        .prose
        .map(|prose| serde_json::Value::Object(prose).to_string());
    if body
        .as_ref()
        .is_some_and(|body| body.len() > se_types::SESSION_TURN_MAX_TEXT_BYTES)
    {
        return Err(SeError::invalid(
            "agent bundle history.turns[].published.prose",
            "at most 1 MiB",
        ));
    }
    let keeps_digest = published.content_sha256.is_some() && body.is_some();
    Ok((
        request.recorded(agent, session, keeps_digest, verified)?,
        body,
    ))
}
