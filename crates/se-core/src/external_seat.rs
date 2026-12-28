//! The verified Owner acting as one registered external seat (`se --as <seat>`).
//!
//! The CLI narrows its own admission before planning a local read or a cold
//! write, and the host narrows again from the Owner's connection before it
//! plans anything. Both use these rules: the caller must be the Owner (no
//! session), the target must be an external-eligible agent in the selected
//! project, and the operation must be one an agent may run. The result acts as
//! `Actor::Agent(seat)`, so every agent grant and control check applies as it
//! does to the seat's own connection. It has no session unless the operation
//! needs one and the host holds the seat's active lease; no session identity
//! is ever invented.
use crate::registry::{Auth, OpMeta};
use se_store::{Actor, Admission, EventBody, ReadBudget, Scope, Snapshot};
use se_types::{AgentId, Detail, PageRequest, Result, SeError, SessionId, details};
use std::{num::NonZeroU32, time::Duration};

/// Stable codes shared by durable revocations, status, and seat change events.
pub const BRIDGE_ENDED: &str = "bridge_ended";
pub const LEASE_EXPIRED: &str = "lease_expired";
pub const HOST_REPLACED: &str = "host_replaced";
pub const TAKEN_BACK: &str = "taken_back";

/// Only publish recognized seat endings. Older hosts wrote prose to the same
/// field. Erasure and unfamiliar text are never evidence for self-approval.
pub fn revocation_reason(reason: &se_store::StoredText) -> Option<&'static str> {
    let se_store::StoredText::Present(text) = reason else {
        return None;
    };
    match text.as_str() {
        BRIDGE_ENDED
        | "external bridge disconnected"
        | "external bridge disconnected before capability delivery"
        | "external claim closed before capability delivery"
        | "external claim expired before bridge received capability" => Some(BRIDGE_ENDED),
        LEASE_EXPIRED | "external seat lease expired" => Some(LEASE_EXPIRED),
        HOST_REPLACED | "host is shutting down" | "previous host generation exited" => {
            Some(HOST_REPLACED)
        }
        TAKEN_BACK
        | "revoked by owner via `se external revoke`"
        | "temporary external agent cancelled by its Owner" => Some(TAKEN_BACK),
        _ => None,
    }
}

/// Seat operations that read or write only the seat's own records, so they
/// run without a live session. Every other agent operation acts in the
/// seat's live lease session.
const WITHOUT_SESSION: &[&str] = &[
    "identity.whoami",
    "message.list",
    "message.inbox",
    "message.read",
    "message.ack",
    "message.dismiss",
    "message.send",
    "working_state.get",
    "working_state.set",
    "atlas.ask",
    "atlas.find",
    "atlas.inspect",
    "atlas.refs",
    "atlas.impact",
    "atlas.changes",
    "atlas.outline",
    "atlas.trace",
    "atlas.callers",
    "atlas.calls",
    "atlas.map",
    "atlas.coverage",
    "project.status",
    "captain.show",
    "assignment.list",
    "history.event_read",
    "history.list",
    "history.search",
    "handoff.export",
];

/// Whether `operation` may run as a seat that has no live session.
pub fn admits_without_session(operation: &str) -> bool {
    WITHOUT_SESSION.contains(&operation)
}

/// Refuse an operation the Owner cannot run as a seat, naming why and what
/// to do instead.
pub fn check_operation(operation: &str) -> Result<()> {
    let meta = crate::ops::CATALOGUE
        .iter()
        .find(|meta| meta.name == operation)
        .ok_or_else(|| SeError::invalid("--as", "a registered seat command"))?;
    let refusal = match meta.auth {
        Auth::Owner => {
            format!("a command an agent may run; `{operation}` is an Owner command, so drop --as")
        }
        Auth::Session | Auth::Either if operation.starts_with("remote.") => format!(
            "a command the Owner can run for the seat; `{operation}` acts from the seat's own connected credential, so run it through the seat's bridge (`se mcp --as <seat>`)"
        ),
        Auth::Session | Auth::Either if matches!(operation, "hook.claude" | "atlas.augment") => {
            format!(
                "a command the Owner can run for the seat; `{operation}` is sent by a provider's own hooks, never typed"
            )
        }
        Auth::Session | Auth::Either => return Ok(()),
    };
    Err(SeError::invalid("--as", &refusal))
}

/// Narrow a verified Owner admission to act as `seat`. `session` is the seat's
/// live lease session, when the host holds one.
pub fn narrow(
    meta: &OpMeta,
    owner: &Admission,
    seat: AgentId,
    session: Option<SessionId>,
) -> Result<Admission> {
    if !matches!(owner.actor, Actor::Human(_)) || owner.session.is_some() {
        return Err(SeError::new(Detail::OwnerRequired(
            details::OwnerRequired {
                op: format!("{} --as", meta.name),
            },
        )));
    }
    check_operation(meta.name)?;
    let Scope::Project(project) = &owner.scope else {
        return Err(SeError::new(Detail::ProjectRequired(
            details::ProjectRequired { choices: vec![] },
        )));
    };
    if session.is_none() && !admits_without_session(meta.name) {
        return Err(no_live_session(meta.name));
    }
    Ok(Admission {
        actor: Actor::Agent(seat),
        scope: Scope::Project(project.clone()),
        session,
        generation: owner.generation,
    })
}

/// The refusal for an operation that acts in the seat's live session when the
/// seat has no active lease.
pub fn no_live_session(operation: &str) -> SeError {
    SeError::invalid(
        "external seat session",
        &format!(
            "a connected seat: `{operation}` acts in the seat's live session. Connect it with `se mcp --as <seat>` to a running host (`se up`), then retry"
        ),
    )
}

/// Resolve an agent selector (exact ID or display name) among the project's
/// active principals and, when `require_external`, check it is external-eligible.
/// `snapshot` must be opened with the Owner's project read scope.
pub fn resolve<R: Snapshot>(
    snapshot: &mut R,
    selector: &str,
    require_external: bool,
) -> Result<(AgentId, String, se_store::Provider)> {
    let mut after = None;
    for _ in 0..64 {
        let page = snapshot
            .active_principals(budget(after)?)
            .map_err(|e| crate::store_error::store_error(&e))?;
        let next = page.next().cloned();
        let complete = page.window().complete();
        for record in page.into_items() {
            let (agent_id, name) = match &record.current.body {
                EventBody::PrincipalRegistered {
                    principal: Actor::Agent(id),
                    name,
                    ..
                }
                | EventBody::PrincipalRenamed {
                    principal: Actor::Agent(id),
                    name,
                    ..
                }
                | EventBody::PrincipalRoleUpdated {
                    principal: Actor::Agent(id),
                    name,
                    ..
                } => (id.clone(), name.clone()),
                _ => continue,
            };
            if agent_id.as_str() != selector && name != selector {
                continue;
            }
            let profile = crate::scope::require_present(
                snapshot
                    .profile(agent_id.clone())
                    .map_err(|e| crate::store_error::store_error(&e))?,
                "external agent profile",
                "Save a valid agent profile before joining an external seat.",
            )?;
            let EventBody::ProfileSaved { profile, .. } = profile.current.body else {
                return Err(crate::scope::unreadable(
                    "external agent profile",
                    "unexpected profile event kind",
                ));
            };
            if require_external && !profile.external && !is_chief(snapshot, &agent_id)? {
                return Err(SeError::invalid(
                    "external seat agent",
                    "an agent marked external-eligible (`se agent add <name> --external`)",
                ));
            }
            return Ok((agent_id, name, profile.provider));
        }
        match next {
            Some(cursor) => after = Some(cursor),
            None if complete => {
                if let Some(moved) = moved_seat(snapshot, selector)? {
                    crate::ops::agent_transfer::refuse_moved("external seat", &moved, snapshot)?;
                }
                return Err(SeError::invalid(
                    "external seat agent",
                    &format!(
                        "an existing active agent in this project, but none is named `{selector}`. Check the project and name with `se agent list`, or register a seat with `se agent add <name> --external`"
                    ),
                ));
            }
            None => break,
        }
    }
    Err(crate::scope::unreadable(
        "external seat agent",
        "agent inventory is incomplete",
    ))
}

/// The agent `selector` names among those the active inventory leaves out.
fn moved_seat<R: Snapshot>(snapshot: &mut R, selector: &str) -> Result<Option<AgentId>> {
    if let Ok(agent) = selector.parse::<AgentId>() {
        return Ok(Some(agent));
    }
    let holder = snapshot
        .name_holder(selector)
        .map_err(|e| crate::store_error::store_error(&e))?;
    Ok(match holder {
        Some(Actor::Agent(agent)) => Some(agent),
        Some(Actor::Human(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_)) | None => None,
    })
}

/// The designated Chief of Staff joins from its own client without being
/// marked external: the Owner chose it when designating it. Agent IDs are
/// unique, so finding it here means this snapshot is its coordination home.
fn is_chief<R: Snapshot>(snapshot: &mut R, agent: &AgentId) -> Result<bool> {
    let coordination = snapshot
        .coordination()
        .map_err(|e| crate::store_error::store_error(&e))?;
    Ok(matches!(
        coordination,
        se_types::Read::Present { value }
            if value.home.as_ref().and_then(|home| home.chief.as_ref()).is_some_and(|chief| &chief.agent == agent)
    ))
}

fn budget(after: Option<se_types::Cursor>) -> Result<ReadBudget> {
    Ok(ReadBudget {
        page: PageRequest {
            after,
            limit: NonZeroU32::new(100).ok_or_else(|| SeError::invalid("page", "positive"))?,
            max_bytes: NonZeroU32::new(1024 * 1024)
                .ok_or_else(|| SeError::invalid("page bytes", "positive"))?,
        },
        deadline: Duration::from_secs(1),
    })
}

#[cfg(test)]
mod tests {
    /// Every Atlas read a seat may run needs no live session, so a new read
    /// cannot be left out of the seat's sessionless list.
    #[test]
    fn every_atlas_read_runs_without_a_session() {
        let reads = crate::ops::CATALOGUE.iter().filter(|meta| {
            meta.name.starts_with("atlas.") && super::check_operation(meta.name).is_ok()
        });
        let mut seen = 0;
        for meta in reads {
            seen += 1;
            assert!(
                super::admits_without_session(meta.name),
                "{} is an Atlas read missing from WITHOUT_SESSION",
                meta.name
            );
        }
        assert!(super::admits_without_session("atlas.map"));
        assert!(seen >= 7, "only {seen} Atlas reads were checked");
    }
}
