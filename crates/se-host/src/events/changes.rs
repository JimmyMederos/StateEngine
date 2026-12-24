//! `project.changed` and `agent.changed` frames from stored events.
//!
//! One home-wide read supplies them: a registration is stored outside its
//! project, a removed project leaves the project list, and a change the Owner
//! makes to an agent is not in that agent's own history. What a session may see
//! is decided here, by the agent and session each change is about.
use super::{EventPushFrame, EventStreamKind, project::SessionScope};
use se_store::{Actor, EventBody, EventKind, SessionSurface, StoredChange, StoredEvent};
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
            EventKind::ProfileSaved,
            EventKind::GrantRecorded,
            EventKind::AgentRetired,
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
    let changed = project_change(change).or_else(|| agent_change(change))?;
    subjects.include(&changed).then(|| EventPushFrame {
        cursor: String::new(),
        event_id: change.event.header.event.clone(),
        kind: changed.kind,
        occurred_at_us: change.event.header.occurred_at_us,
        payload: changed.payload,
    })
}

fn registered_name(origin: Option<&StoredEvent>) -> Option<&str> {
    match &origin?.body {
        EventBody::ProjectRegistered { name, .. } => Some(name),
        _ => None,
    }
}

fn project_change(change: &StoredChange) -> Option<Changed> {
    let origin = change.origin.as_ref();
    let (project, action, name) = match &change.event.body {
        EventBody::ProjectRegistered { project, name, .. } => (project, "created", Some(&**name)),
        EventBody::ProjectUpdated { project, name, .. } => (project, "updated", Some(&**name)),
        EventBody::ProjectMoved { project, name, .. } => (project, "moved", Some(&**name)),
        EventBody::ProjectRemoved { project, .. } => (project, "removed", registered_name(origin)),
        EventBody::ProjectCaptainChanged { project, .. } => {
            (project, "captain_changed", registered_name(origin))
        }
        _ => return None,
    };
    Some(Changed {
        kind: EventStreamKind::ProjectChanged,
        project: project.clone(),
        agent: None,
        session: None,
        payload: json!({
            "project_id": project,
            "action": action,
            "name": name,
        }),
    })
}

fn agent_change(change: &StoredChange) -> Option<Changed> {
    let event = &change.event;
    let se_store::Scope::Project(project) = &event.header.scope else {
        return None;
    };
    let changed = |agent: &AgentId, session: Option<&SessionId>, facts: serde_json::Value| {
        let mut payload = json!({ "project_id": project, "agent_id": agent });
        if let (Some(payload), serde_json::Value::Object(facts)) = (payload.as_object_mut(), facts)
        {
            payload.extend(facts);
        }
        Some(Changed {
            kind: EventStreamKind::AgentChanged,
            project: project.clone(),
            agent: Some(agent.clone()),
            session: session.cloned(),
            payload,
        })
    };
    match &event.body {
        EventBody::PrincipalRegistered {
            principal: Actor::Agent(agent),
            name,
            ephemeral,
            ..
        } => changed(
            agent,
            None,
            json!({ "change": "created", "name": name, "temporary": ephemeral.is_some() }),
        ),
        EventBody::PrincipalRenamed {
            principal: Actor::Agent(agent),
            name,
            ..
        } => changed(agent, None, json!({ "change": "renamed", "name": name })),
        // An agent's first profile is part of its creation.
        EventBody::ProfileSaved {
            expected: se_store::Expected::Absent,
            ..
        } => None,
        EventBody::ProfileSaved { agent, .. }
        | EventBody::GrantRecorded {
            principal: Actor::Agent(agent),
            ..
        } => changed(agent, None, json!({ "change": "config" })),
        EventBody::AgentRetired {
            agent,
            reason,
            final_session,
        } => changed(
            agent,
            final_session.as_ref(),
            json!({ "change": "retired", "reason": reason, "session_id": final_session }),
        ),
        EventBody::SessionActivated { session, .. } => {
            let agent = seat_holder(change.origin.as_ref())?;
            changed(agent, Some(session), seat(session, "connected"))
        }
        EventBody::SessionEnded { session, .. } => {
            let agent = seat_holder(change.origin.as_ref())?;
            changed(agent, Some(session), seat(session, "ended"))
        }
        EventBody::SessionRevoked { session, .. } => {
            let agent = seat_holder(change.origin.as_ref())?;
            changed(agent, Some(session), seat(session, "revoked"))
        }
        _ => None,
    }
}

fn seat(session: &SessionId, state: &str) -> serde_json::Value {
    json!({ "change": "seat_changed", "session_id": session, "state": state })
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
