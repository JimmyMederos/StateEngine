//! What happens in a host without a stored event: tool approvals opening and
//! closing, and turns an external seat reports. A bounded ring keeps the newest
//! of them for a subscriber that reconnects to the same host; nothing here
//! survives it. Subscribers wait on a watch, so an idle feed wakes nobody.
use super::{
    EventPushFrame, EventStreamKind,
    admit::{AdmittedSubscribe, SubscribePrincipal},
};
use se_core::ops::PendingApprovalView;
use se_types::{AgentId, EventId, ProjectId, Result, SessionId};
use serde_json::json;
use std::{
    collections::VecDeque,
    sync::{Mutex, MutexGuard, PoisonError},
};
use tokio::sync::watch;

/// Changes kept for a subscriber that falls behind or reconnects.
pub(super) const RETAINED: usize = 512;
/// A tool name longer than this is shortened; the approval list has it whole.
const TOOL_BYTES: usize = 200;

/// How one tool approval ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ApprovalOutcome {
    Approved,
    Denied,
    /// Withdrawn or replaced by its harness, or closed without a confirmed answer.
    Cancelled,
    SessionEnded,
}

impl ApprovalOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Cancelled => "cancelled",
            Self::SessionEnded => "session_ended",
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum LiveChange {
    ApprovalRequested(Box<PendingApprovalView>),
    ApprovalDecided {
        approval: Box<PendingApprovalView>,
        outcome: ApprovalOutcome,
    },
    /// An external seat's runner began or ended a turn.
    SeatActivity {
        project: ProjectId,
        agent: AgentId,
        session: SessionId,
        state: &'static str,
    },
}

#[derive(Clone)]
struct LiveEvent {
    position: u64,
    event: EventId,
    at_us: i64,
    change: LiveChange,
}

/// The feed's part of a stream, read from one position.
pub(crate) struct LiveBatch {
    /// Each frame this subscriber may see, with its position. The cursor is
    /// left for the stream, which alone knows how far its stored part is.
    pub(crate) frames: Vec<(u64, EventPushFrame)>,
    /// Changes after the position were dropped before they could be read.
    pub(crate) lost: bool,
    pub(crate) head: u64,
}

pub(crate) struct LiveFeed {
    ring: Mutex<VecDeque<LiveEvent>>,
    /// Position of the newest change; the first one is 1.
    head: watch::Sender<u64>,
}

impl Default for LiveFeed {
    fn default() -> Self {
        Self {
            ring: Mutex::default(),
            head: watch::channel(0).0,
        }
    }
}

impl LiveFeed {
    /// The ring is only ever pushed to and trimmed, so a panic elsewhere while
    /// it was held left nothing half written.
    fn ring(&self) -> MutexGuard<'_, VecDeque<LiveEvent>> {
        self.ring.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Publish one change. A change that cannot be stamped still takes its
    /// position, so subscribers learn that one was lost.
    pub(crate) fn publish(&self, change: LiveChange) {
        let stamp = stamp();
        let mut ring = self.ring();
        let position = self.head.borrow().saturating_add(1);
        match stamp {
            Ok((event, at_us)) => ring.push_back(LiveEvent {
                position,
                event,
                at_us,
                change,
            }),
            Err(error) => diagnostic!("A live update was not published: {error}"),
        }
        while ring.len() > RETAINED {
            ring.pop_front();
        }
        self.head.send_replace(position);
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<u64> {
        self.head.subscribe()
    }

    pub(crate) fn head(&self) -> u64 {
        *self.head.borrow()
    }

    /// Everything after `position` that `sub` may see and asked for.
    pub(crate) fn after(&self, position: u64, sub: &AdmittedSubscribe) -> LiveBatch {
        let ring = self.ring();
        let head = self.head();
        let newer = ring.iter().filter(|event| event.position > position);
        LiveBatch {
            lost: position > head || newer.clone().count() as u64 != head - position,
            frames: newer
                .filter_map(|event| Some((event.position, event.frame(sub)?)))
                .collect(),
            head,
        }
    }
}

fn stamp() -> Result<(EventId, i64)> {
    let now_us = crate::runtime::start::now_unix_micros()?;
    let millis = u64::try_from(now_us / 1_000)
        .map_err(|_| se_types::SeError::invalid("system clock", "a time after 1970"))?;
    let nonce = crate::client::auth::fresh_nonce()?;
    let mut random = [0; 10];
    random.copy_from_slice(&nonce[..10]);
    Ok((EventId::from_parts(millis, random)?, now_us))
}

impl LiveEvent {
    /// This change as `sub` may see it: approvals are the Owner's alone, and
    /// an agent's session sees only its own turns.
    fn frame(&self, sub: &AdmittedSubscribe) -> Option<EventPushFrame> {
        let (kind, project, agent) = match &self.change {
            LiveChange::ApprovalRequested(view) => (
                EventStreamKind::ApprovalRequested,
                &view.project_id,
                &view.agent_id,
            ),
            LiveChange::ApprovalDecided { approval, .. } => (
                EventStreamKind::ApprovalDecided,
                &approval.project_id,
                &approval.agent_id,
            ),
            LiveChange::SeatActivity { project, agent, .. } => {
                (EventStreamKind::AgentChanged, project, agent)
            }
        };
        let permitted = match &sub.principal {
            SubscribePrincipal::Owner { .. } => true,
            SubscribePrincipal::Session {
                project: own_project,
                agent: own_agent,
                session: own_session,
                ..
            } => match &self.change {
                LiveChange::ApprovalRequested(_) | LiveChange::ApprovalDecided { .. } => false,
                LiveChange::SeatActivity { session, .. } => {
                    (project, agent, session) == (own_project, own_agent, own_session)
                }
            },
        };
        let selected = sub.wants(kind)
            && sub
                .project_filter
                .as_ref()
                .is_none_or(|only| only == project)
            && sub.agent_filter.as_ref().is_none_or(|only| only == agent);
        (permitted && selected).then(|| EventPushFrame {
            cursor: String::new(),
            event_id: self.event.clone(),
            kind,
            occurred_at_us: self.at_us,
            payload: self.payload(),
        })
    }

    fn payload(&self) -> serde_json::Value {
        match &self.change {
            LiveChange::ApprovalRequested(view) => json!({
                "approval_id": view.approval_id,
                "project_id": view.project_id,
                "agent_id": view.agent_id,
                "agent_name": view.agent_name,
                "provider": view.provider,
                "tool": se_types::terminal::preview_line(&view.tool, TOOL_BYTES, "..."),
                "requested_at_us": view.requested_at_us,
                "grant": view.grant,
            }),
            LiveChange::ApprovalDecided { approval, outcome } => json!({
                "approval_id": approval.approval_id,
                "project_id": approval.project_id,
                "agent_id": approval.agent_id,
                "outcome": outcome.as_str(),
            }),
            LiveChange::SeatActivity {
                project,
                agent,
                session,
                state,
            } => json!({
                "project_id": project,
                "agent_id": agent,
                "change": "activity",
                "session_id": session,
                "state": state,
            }),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use se_store::RecordIdentity as _;
    use se_types::{HumanId, SeError};

    fn ids(n: u8) -> Result<(ProjectId, AgentId, SessionId)> {
        Ok((
            ProjectId::from_parts(1_700_000_000_000, [n; 10])?,
            AgentId::from_parts(1_700_000_000_000, [n; 10])?,
            SessionId::from_parts(1_700_000_000_000, [n; 10])?,
        ))
    }

    fn subscriber(principal: SubscribePrincipal, kinds: &[EventStreamKind]) -> AdmittedSubscribe {
        AdmittedSubscribe {
            principal,
            project_filter: None,
            agent_filter: None,
            after_cursor: None,
            filter: Some(kinds.to_vec()),
            max_batch_bytes: 65536,
        }
    }

    fn owner(kinds: &[EventStreamKind]) -> Result<AdmittedSubscribe> {
        let human = HumanId::from_parts(1_700_000_000_000, [9; 10])?;
        Ok(subscriber(SubscribePrincipal::Owner { human }, kinds))
    }

    fn payloads(feed: &LiveFeed, kind: EventStreamKind) -> Result<Vec<serde_json::Value>> {
        let batch = feed.after(0, &owner(&[kind])?);
        Ok(batch.frames.into_iter().map(|(_, f)| f.payload).collect())
    }

    fn text(value: &serde_json::Value) -> Result<String> {
        value
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| SeError::invalid("live payload", "a text field"))
    }

    /// Every approval ID announced as requested so far.
    pub(crate) fn requested(feed: &LiveFeed) -> Result<Vec<String>> {
        payloads(feed, EventStreamKind::ApprovalRequested)?
            .iter()
            .map(|payload| text(&payload["approval_id"]))
            .collect()
    }

    /// Every approval announced as closed so far, with its outcome.
    pub(crate) fn decided(feed: &LiveFeed) -> Result<Vec<(String, String)>> {
        payloads(feed, EventStreamKind::ApprovalDecided)?
            .iter()
            .map(|payload| Ok((text(&payload["approval_id"])?, text(&payload["outcome"])?)))
            .collect()
    }

    fn turn(n: u8, state: &'static str) -> Result<LiveChange> {
        let (project, agent, session) = ids(n)?;
        Ok(LiveChange::SeatActivity {
            project,
            agent,
            session,
            state,
        })
    }

    fn approval(n: u8) -> Result<LiveChange> {
        let (project_id, agent_id, _) = ids(n)?;
        Ok(LiveChange::ApprovalRequested(Box::new(
            PendingApprovalView {
                approval_id: format!("apr_{n:016x}"),
                project_id,
                agent_id,
                agent_name: "helper".into(),
                provider: se_types::Provider::Acp,
                tool: "x".repeat(5000),
                summary: String::new(),
                summary_complete: true,
                request: None,
                request_complete: true,
                grant: None,
                requested_at: String::new(),
                requested_at_us: 1,
            },
        )))
    }

    /// Protects: a session's stream carries its own turns and nothing of an
    /// approval, another agent or an earlier session, whatever it asks for.
    #[test]
    fn a_session_sees_only_its_own_turns() -> Result<()> {
        let feed = LiveFeed::default();
        for change in [approval(1)?, turn(1, "busy")?, turn(2, "busy")?] {
            feed.publish(change);
        }
        let (project, agent, session) = ids(1)?;
        let principal = |session| -> Result<_> {
            Ok(SubscribePrincipal::Session {
                secret: std::sync::Arc::new(se_types::Secret::new(vec![1; 32])?),
                purpose: crate::external::EXTERNAL_SESSION_CAPABILITY,
                external_peer: None,
                project: project.clone(),
                agent: agent.clone(),
                session,
                credential: se_store::RecordId::from_parts(1_700_000_000_000, [1; 10])
                    .map_err(|e| se_core::store_error::store_error(&e))?,
            })
        };
        let batch = feed.after(0, &subscriber(principal(session)?, EventStreamKind::ALL));
        let states: Vec<_> = batch.frames.iter().map(|(n, f)| (*n, f.kind)).collect();
        assert_eq!(states, [(2, EventStreamKind::AgentChanged)]);
        let later = principal(ids(3)?.2)?;
        let batch = feed.after(0, &subscriber(later, EventStreamKind::ALL));
        assert!(batch.frames.is_empty() && !batch.lost);

        let everything = feed.after(0, &owner(EventStreamKind::ALL)?);
        assert_eq!(everything.frames.len(), 3);
        assert!(
            everything
                .frames
                .iter()
                .all(|(_, frame)| frame.payload.to_string().len() < 1024),
            "a long tool name does not make a long frame"
        );
        Ok(())
    }

    /// Protects: the feed stays bounded, and a reader it left behind is told.
    #[test]
    fn a_reader_left_behind_learns_that_changes_were_lost() -> Result<()> {
        let feed = LiveFeed::default();
        let all = owner(EventStreamKind::ALL)?;
        assert!(!feed.after(0, &all).lost);
        for _ in 0..RETAINED {
            feed.publish(turn(1, "busy")?);
        }
        let first = feed.after(0, &all);
        assert_eq!((first.frames.len(), first.lost), (RETAINED, false));
        feed.publish(turn(1, "idle")?);
        let behind = feed.after(0, &all);
        assert_eq!((behind.frames.len(), behind.lost), (RETAINED, true));
        let current = feed.after(first.head, &all);
        assert_eq!((current.frames.len(), current.lost), (1, false));
        assert!(feed.after(current.head + 1, &all).lost, "from another feed");
        Ok(())
    }
}
