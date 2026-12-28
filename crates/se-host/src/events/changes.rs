//! `project.changed` and `agent.changed` frames from stored events.
//!
//! One home-wide read supplies them: a registration is stored outside its
//! project, a removed project leaves the project list, and a change the Owner
//! makes to an agent is not in that agent's own history. What a session may see
//! is decided here, by the agent and session each change is about.
use super::{EventPushFrame, EventStreamKind, project::SessionScope};
use se_store::{Actor, EventBody, EventKind, Scope, SessionSurface, StoredChange, StoredEvent};
use se_types::{AgentId, ProjectId, SessionId};
use serde_json::json;

/// Stored event kinds the selected frame kinds are read from.
pub(super) fn event_kinds(wanted: &[EventStreamKind]) -> Vec<EventKind> {
    let mut kinds = Vec::new();
    if wanted.contains(&EventStreamKind::ProjectChanged) {
        kinds.extend([
            EventKind::ProjectRegistered,
            EventKind::ProjectUpdated,
            EventKind::ProjectMoved,
            EventKind::ProjectRemoved,
            EventKind::ProjectCaptainChanged,
        ]);
    }
    if wanted.contains(&EventStreamKind::AgentChanged) {
        kinds.extend([
            EventKind::PrincipalRegistered,
            EventKind::PrincipalRenamed,
            EventKind::PrincipalRoleUpdated,
            EventKind::ProfileSaved,
            EventKind::GrantRecorded,
            EventKind::AgentRetired,
            EventKind::AgentMoved,
            EventKind::SessionActivated,
            EventKind::SessionEnded,
            EventKind::SessionRevoked,
        ]);
    }
    kinds
}

/// Which subjects a subscriber selected, or is held to.
pub(super) struct Subjects<'a> {
    pub(super) project: Option<&'a ProjectId>,
    pub(super) agent: Option<&'a AgentId>,
    pub(super) session: Option<&'a SessionScope<'a>>,
}

impl Subjects<'_> {
    fn include(&self, frame: &Changed) -> bool {
        let selected = self.project.is_none_or(|only| only == &frame.project)
            && self
                .agent
                .is_none_or(|only| Some(only) == frame.agent.as_ref());
        selected
            && self.session.is_none_or(|own| {
                frame.agent.as_ref() == Some(own.agent)
                    && frame
                        .session
                        .as_ref()
                        .is_none_or(|session| session == own.session)
            })
    }
}

/// One change, with whom it is about.
struct Changed {
    kind: EventStreamKind,
    project: ProjectId,
    agent: Option<AgentId>,
    session: Option<SessionId>,
    payload: serde_json::Value,
}

/// The frame for `change`, if it is one of these and about a selected subject.
/// The stream sets its cursor.
pub(super) fn frame(change: &StoredChange, subjects: &Subjects<'_>) -> Option<EventPushFrame> {
    let changed = changed(change)?;
    subjects.include(&changed).then(|| EventPushFrame {
        cursor: String::new(),
        event_id: change.event.header.event.clone(),
        kind: changed.kind,
        occurred_at_us: change.event.header.occurred_at_us,
        payload: changed.payload,
    })
}

/// Every stored event is named here, so a new one is a decision about who
/// hears of it.
fn changed(change: &StoredChange) -> Option<Changed> {
    match &change.event.body {
        EventBody::ProjectRegistered { project, name, .. } => named(project, "created", name),
        EventBody::ProjectUpdated { project, name, .. } => named(project, "updated", name),
        EventBody::ProjectMoved { project, name, .. } => named(project, "moved", name),
        EventBody::ProjectRemoved { project, .. } => {
            project_change(project, "removed", registered_name(change))
        }
        EventBody::ProjectCaptainChanged { project, .. } => {
            project_change(project, "captain_changed", registered_name(change))
        }
        EventBody::PrincipalRegistered {
            principal,
            name,
            ephemeral,
            ..
        } => created(change, principal, name, ephemeral.is_some()),
        EventBody::PrincipalRenamed {
            principal, name, ..
        } => renamed(change, principal, name),
        // An agent's first profile is part of its creation.
        EventBody::ProfileSaved {
            expected: se_store::Expected::Absent,
            ..
        } => None,
        EventBody::ProfileSaved { agent, .. } => configured(change, agent),
        EventBody::PrincipalRoleUpdated { principal, .. }
        | EventBody::GrantRecorded { principal, .. } => configured(change, agent_of(principal)?),
        EventBody::AgentRetired {
            agent,
            reason,
            final_session,
        } => retired(change, agent, reason, final_session.as_ref()),
        EventBody::AgentMoved { agent, to, .. } => moved(change, agent, to),
        EventBody::SessionActivated { session, .. } => seat_change(change, session, "connected"),
        EventBody::SessionEnded { session, .. } => seat_change(change, session, "ended"),
        EventBody::SessionRevoked { session, .. } => seat_change(change, session, "revoked"),
        EventBody::ChannelRecorded { .. }
        | EventBody::RemoteSecurity { .. }
        | EventBody::RemoteMessageAttributed { .. }
        | EventBody::RemoteLaunchAttributed { .. }
        | EventBody::RemoteDelegateAttributed { .. }
        | EventBody::RemoteMailboxRecorded { .. }
        | EventBody::CaptainMessageRouted { .. }
        | EventBody::CoordinationHomeCreated { .. }
        | EventBody::ChiefDesignated { .. }
        | EventBody::ProjectAttached { .. }
        | EventBody::ProjectAttachmentRevoked { .. }
        | EventBody::ChiefDirectiveRouted { .. }
        | EventBody::AssignmentOpened { .. }
        | EventBody::AssignmentTransitioned { .. }
        | EventBody::AliasImported { .. }
        | EventBody::SessionPrepared { .. }
        | EventBody::CredentialIssued { .. }
        | EventBody::CredentialActivated { .. }
        | EventBody::CredentialRotated { .. }
        | EventBody::CredentialRevoked { .. }
        | EventBody::MessageSent { .. }
        | EventBody::WorkMessageSent { .. }
        | EventBody::MessageDelivered { .. }
        | EventBody::MessageRead { .. }
        | EventBody::MessageDismissed { .. }
        | EventBody::MessageSuperseded { .. }
        | EventBody::DecisionProposed { .. }
        | EventBody::DecisionRatified { .. }
        | EventBody::DecisionRejected { .. }
        | EventBody::DecisionRetracted { .. }
        | EventBody::DecisionSuperseded { .. }
        | EventBody::SessionTurn { .. }
        | EventBody::SessionTurnPublished { .. }
        | EventBody::CaptureSource { .. }
        | EventBody::CaptureProgress { .. }
        | EventBody::CaptureVerified { .. }
        | EventBody::CaptureFailed { .. }
        | EventBody::CaptureSuppressed { .. }
        | EventBody::ProcessRegistered { .. }
        | EventBody::ProcessTransition { .. }
        | EventBody::WorkingStateSet { .. }
        | EventBody::CursorRecorded { .. }
        | EventBody::CursorAcknowledged { .. }
        | EventBody::EffectRequested { .. }
        | EventBody::EffectOffered { .. }
        | EventBody::EffectSettled { .. }
        | EventBody::IntegrationRecorded { .. }
        | EventBody::RuntimeOwnerEstablished { .. }
        | EventBody::RuntimeHandoverRecorded { .. }
        | EventBody::BackupRecorded { .. }
        | EventBody::ImportStarted { .. }
        | EventBody::ImportProgress { .. }
        | EventBody::ImportFinished { .. }
        | EventBody::ImportUnreadable { .. }
        | EventBody::LegacyRetained { .. }
        | EventBody::TurnErased { .. }
        | EventBody::MessageErased { .. }
        | EventBody::ErasureRequested { .. }
        | EventBody::ErasureCompleted { .. }
        | EventBody::RecoveryRecorded { .. } => None,
    }
}

fn retired(
    change: &StoredChange,
    agent: &AgentId,
    reason: &se_store::RetirementReason,
    session: Option<&SessionId>,
) -> Option<Changed> {
    let facts = json!({ "change": "retired", "reason": reason, "session_id": session });
    agent_change(change, agent, session, facts)
}

fn moved(change: &StoredChange, agent: &AgentId, to: &str) -> Option<Changed> {
    agent_change(change, agent, None, json!({ "change": "moved", "to": to }))
}

fn named(project: &ProjectId, action: &str, name: &str) -> Option<Changed> {
    project_change(project, action, Some(name))
}

fn project_change(project: &ProjectId, action: &str, name: Option<&str>) -> Option<Changed> {
    Some(Changed {
        kind: EventStreamKind::ProjectChanged,
        project: project.clone(),
        agent: None,
        session: None,
        payload: json!({ "project_id": project, "action": action, "name": name }),
    })
}

/// The name a project was registered under, for a change that has none.
fn registered_name(change: &StoredChange) -> Option<&str> {
    match &change.origin.as_ref()?.body {
        EventBody::ProjectRegistered { name, .. } => Some(name),
        _ => None,
    }
}

/// The agent a principal is. No other principal is on a project's agent list.
fn agent_of(principal: &Actor) -> Option<&AgentId> {
    match principal {
        Actor::Agent(agent) => Some(agent),
        Actor::Human(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_) => None,
    }
}

fn created(
    change: &StoredChange,
    principal: &Actor,
    name: &str,
    temporary: bool,
) -> Option<Changed> {
    let facts = json!({ "change": "created", "name": name, "temporary": temporary });
    agent_change(change, agent_of(principal)?, None, facts)
}

fn renamed(change: &StoredChange, principal: &Actor, name: &str) -> Option<Changed> {
    let facts = json!({ "change": "renamed", "name": name });
    agent_change(change, agent_of(principal)?, None, facts)
}

fn configured(change: &StoredChange, agent: &AgentId) -> Option<Changed> {
    agent_change(change, agent, None, json!({ "change": "config" }))
}

fn seat_change(change: &StoredChange, session: &SessionId, state: &str) -> Option<Changed> {
    let agent = seat_holder(change.origin.as_ref())?;
    let mut facts = json!({ "change": "seat_changed", "session_id": session, "state": state });
    if let EventBody::SessionRevoked { reason, .. } = &change.event.body
        && let Some(code) = se_core::external_seat::revocation_reason(reason)
    {
        facts["revocation_reason"] = json!(code);
        if code == se_core::external_seat::TAKEN_BACK
            && matches!(change.event.header.actor, Actor::Human(_))
        {
            facts["revoked_by"] = json!("owner");
        }
    }
    agent_change(change, agent, Some(session), facts)
}

/// A change to one agent of the project the event is stored in.
fn agent_change(
    change: &StoredChange,
    agent: &AgentId,
    session: Option<&SessionId>,
    facts: serde_json::Value,
) -> Option<Changed> {
    let Scope::Project(project) = &change.event.header.scope else {
        return None;
    };
    let mut payload = json!({ "project_id": project, "agent_id": agent });
    if let (Some(payload), serde_json::Value::Object(facts)) = (payload.as_object_mut(), facts) {
        payload.extend(facts);
    }
    Some(Changed {
        kind: EventStreamKind::AgentChanged,
        project: project.clone(),
        agent: Some(agent.clone()),
        session: session.cloned(),
        payload,
    })
}

/// The agent whose external seat a session was; a managed one is no seat, and
/// `agent.state` follows its process.
fn seat_holder(prepared: Option<&StoredEvent>) -> Option<&AgentId> {
    match &prepared?.body {
        EventBody::SessionPrepared {
            agent,
            surface: Some(SessionSurface::External),
            ..
        } => Some(agent),
        _ => None,
    }
}
