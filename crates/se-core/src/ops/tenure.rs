//! How long a registered agent is meant to exist, which also decides its place
//! in a delegation tree.
use crate::{commit::Cx, scope, store_error::store_error};
use se_store::{Actor, EphemeralSpec, EventBody, Snapshot, StoredText};
use se_types::{AgentId, Read, Result};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Tenure {
    /// Kept for as long as its project; roots its own delegation tree.
    Saved,
    /// A temporary external agent the Owner opened for a client of their own.
    /// It roots a tree like a saved agent and is retired only once idle.
    IdleExternal,
    /// A temporary helper below the agent or Owner that created it.
    Helper,
}

impl Tenure {
    /// The tenure an original registration records; `None` for other facts.
    pub(crate) fn of<T>(registration: &EventBody<T>) -> Option<Self> {
        let EventBody::PrincipalRegistered { ephemeral, .. } = registration else {
            return None;
        };
        Some(match ephemeral {
            None => Self::Saved,
            Some(spec) if spec.idle_ttl => Self::IdleExternal,
            Some(_) => Self::Helper,
        })
    }

    /// `agent`'s tenure; `None` when it is not registered.
    pub(crate) fn read<R: Snapshot>(agent: &AgentId, cx: &mut Cx<'_, R>) -> Result<Option<Self>> {
        Ok(registration(agent, cx)?.and_then(|body| Self::of(&body)))
    }
}

/// `agent`'s original registration; `None` only when it has none. One that
/// cannot be read refuses, so no caller mistakes it for a saved agent.
fn registration<R: Snapshot>(
    agent: &AgentId,
    cx: &mut Cx<'_, R>,
) -> Result<Option<EventBody<StoredText>>> {
    let registered = cx
        .read
        .principal(Actor::Agent(agent.clone()))
        .map_err(|error| store_error(&error))?;
    match registered {
        Read::Present { value } => Ok(Some(match value.original {
            Some(original) => original.body,
            None => value.current.body,
        })),
        Read::Absent { .. } => Ok(None),
        Read::Unknown { what } => Err(scope::unreadable("agent registration", &what)),
        Read::Unreadable { source, reason, .. } => Err(scope::unreadable(&source, &reason)),
    }
}

/// The idle seconds after which a temporary external agent is retired.
pub(crate) fn idle_ttl(ephemeral: Option<&EphemeralSpec>) -> Option<u32> {
    ephemeral
        .filter(|spec| spec.idle_ttl)
        .map(|spec| spec.ttl_seconds)
}

/// [`idle_ttl`] of a registered agent; `None` when it is not registered.
pub(crate) fn read_idle_ttl<R: Snapshot>(
    agent: &AgentId,
    cx: &mut Cx<'_, R>,
) -> Result<Option<u32>> {
    let Some(EventBody::PrincipalRegistered { ephemeral, .. }) = registration(agent, cx)? else {
        return Ok(None);
    };
    Ok(idle_ttl(ephemeral.as_ref()))
}
