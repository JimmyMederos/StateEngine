//! Commit callbacks are coalesced hints. Recipient state is always reread under
//! its verified scope; neither a queued write nor an IPC reply is delivery.
use se_store::{Actor, AtomicBatch, EventBody, Role, Scope};
use se_types::{AgentId, ProjectId};

/// A coalesced scheduling hint, with no message bodies or queue admission state.
pub(crate) struct NativeSignal {
    pub(crate) dirty: std::sync::atomic::AtomicBool,
    changed: std::sync::Arc<tokio::sync::Notify>,
}
impl NativeSignal {
    pub(crate) fn new(changed: std::sync::Arc<tokio::sync::Notify>) -> Self {
        Self {
            dirty: std::sync::atomic::AtomicBool::new(false),
            changed,
        }
    }
    pub(crate) fn wake(&self) {
        self.dirty.store(true, std::sync::atomic::Ordering::Release);
        self.changed.notify_one();
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MailRecipient {
    pub project: ProjectId,
    pub agent: AgentId,
}
#[derive(Default)]
pub(crate) struct Revocations {
    pub sessions: Vec<(ProjectId, se_types::SessionId)>,
    pub credentials: Vec<(ProjectId, se_store::RecordId)>,
}
impl Revocations {
    pub(crate) fn affects(
        &self,
        project: &ProjectId,
        session: &se_types::SessionId,
        credential: Option<se_store::RecordId>,
    ) -> bool {
        self.sessions
            .iter()
            .any(|(p, s)| p == project && s == session)
            || self
                .credentials
                .iter()
                .any(|(p, c)| p == project && Some(*c) == credential)
    }
}
pub(crate) fn revocations(batch: &AtomicBatch) -> Revocations {
    let mut result = Revocations::default();
    for event in &batch.events {
        let Scope::Project(project) = &event.header.scope else {
            continue;
        };
        match &event.body {
            EventBody::SessionEnded { session, .. } | EventBody::SessionRevoked { session, .. } => {
                result.sessions.push((project.clone(), session.clone()))
            }
            EventBody::SessionActivated {
                incumbent: Some((session, _)),
                ..
            } => result.sessions.push((project.clone(), session.clone())),
            EventBody::CredentialRevoked { credential, .. }
            | EventBody::CredentialRotated { credential, .. } => {
                result.credentials.push((project.clone(), *credential))
            }
            _ => (),
        }
    }
    result
}
pub(crate) fn recipients(batch: &AtomicBatch) -> Vec<MailRecipient> {
    let mut result = Vec::new();
    for event in &batch.events {
        let Scope::Project(project) = &event.header.scope else {
            continue;
        };
        if let EventBody::WorkMessageSent {
            work, quiet: false, ..
        } = &event.body
        {
            for agent in &work.addressees {
                let recipient = MailRecipient {
                    project: project.clone(),
                    agent: agent.clone(),
                };
                if !result.contains(&recipient) {
                    result.push(recipient);
                }
            }
            continue;
        }
        let agent = match &event.body {
            EventBody::MessageSent {
                quiet: false,
                recipient: Actor::Agent(agent),
                ..
            }
            | EventBody::MessageRead {
                recipient: Actor::Agent(agent),
                ..
            }
            | EventBody::MessageDismissed {
                recipient: Actor::Agent(agent),
                ..
            }
            | EventBody::SessionTurn {
                agent,
                role: Role::User,
                ..
            }
            | EventBody::SessionPrepared { agent, .. } => agent,
            _ => continue,
        };
        let recipient = MailRecipient {
            project: project.clone(),
            agent: agent.clone(),
        };
        if !result.contains(&recipient) {
            result.push(recipient);
        }
    }
    result
}
