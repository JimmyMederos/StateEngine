//! The verified Owner acting as one registered external seat (`se --as <seat>`).
//!
//! The CLI narrows its own admission before planning a local read or a cold
//! write, and the host narrows again from the Owner's connection before it
//! plans anything. Both use these rules: the caller must be the Owner (no
//! session), the target must be an external-eligible agent in the selected
//! project, and only a fixed set of seat operations is allowed. The result acts
//! as `Actor::Agent(seat)` with no session unless the host holds the seat's
//! active lease; no session identity is ever invented.
use crate::registry::OpMeta;
use se_store::{Actor, Admission, EventBody, ReadBudget, Scope, Snapshot};
use se_types::{AgentId, Detail, PageRequest, Result, SeError, SessionId, details};
use std::{num::NonZeroU32, time::Duration};

/// Operations the Owner may run as an external seat.
pub const ALLOWLIST: &[&str] = &[
    "identity.whoami",
    "message.list",
    "message.read",
    "message.ack",
    "message.dismiss",
    "message.send",
    "working_state.get",
    "working_state.set",
    "session.publish_turn",
    "atlas.inspect",
    "atlas.find",
    "atlas.changes",
];

/// Records a turn of a live session, so it needs the seat's active lease.
const SESSION_ONLY: &str = "session.publish_turn";

/// Whether `operation` may run as a seat that has no live session.
pub fn admits_without_session(operation: &str) -> bool {
    operation != SESSION_ONLY && ALLOWLIST.contains(&operation)
}

/// Refuse an operation outside [`ALLOWLIST`], naming what `--as` supports.
pub fn check_operation(operation: &str) -> Result<()> {
    if ALLOWLIST.contains(&operation) {
        return Ok(());
    }
    Err(SeError::invalid(
        "--as",
        &format!(
            "a seat command (whoami, msg list|read|ack|dismiss|send, working-state, session publish-turn, atlas inspect|find|changes); `{operation}` runs as the Owner, so drop --as"
        ),
    ))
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
        return Err(no_live_session());
    }
    Ok(Admission {
        actor: Actor::Agent(seat),
        scope: Scope::Project(project.clone()),
        session,
        generation: owner.generation,
    })
}

/// The refusal for a session-only operation when the seat has no live lease.
pub fn no_live_session() -> SeError {
    SeError::invalid(
        "external seat session",
        "a connected seat: `session publish-turn` records a turn of the seat's live session. Connect it with `se mcp --as <seat>` to a running host (`se up`), then retry",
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
            if require_external && !profile.external {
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
