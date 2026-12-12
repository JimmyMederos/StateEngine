//! Checks that must see the same SQLite write transaction as agent creation or launch.
use crate::{
    codec,
    connection::project_id,
    error::*,
    identity::{key, scope_key},
    *,
};
use rusqlite::{Connection, OptionalExtension, params};

mod lineage;
pub use lineage::{DelegationLineage, MAX_DELEGATION_DEPTH};
pub(crate) use lineage::{read_lineage, walk};

enum Change<'a> {
    /// `agent.create`: only a saved agent holding its grant creates.
    Create,
    /// `delegate.start`: the caller's whole creator chain must authorize it.
    Delegate,
    Reserve(&'a se_types::AgentId),
}

pub(crate) fn validate(
    c: &Connection,
    batch: &AtomicBatch,
    info: &StoreInfo,
    recorded: i64,
) -> StoreResult<bool> {
    let Actor::Agent(actor) = &batch.admission.actor else {
        return Ok(false);
    };
    let Some(change) = change(batch)? else {
        return Ok(false);
    };
    let policy = batch
        .delegated
        .ok_or_else(|| refused("current delegated write policy is unavailable"))?;
    if !(1..=16).contains(&policy.max_active_children)
        || !(1..=86_400).contains(&policy.ttl_seconds)
        || !(1..=MAX_DELEGATION_DEPTH).contains(&policy.max_depth)
    {
        return Err(refused("invalid delegated write limits"));
    }
    let project = project_id(c, &batch.admission.scope, false)?;
    let scope = scope_key(c, &batch.admission.scope, false)?;
    let parent = key(c, "agent", actor.as_str(), &scope, false)?;
    let agent = match change {
        Change::Reserve(agent) => agent,
        Change::Delegate => {
            let chain =
                lineage::authorize(c, &project, &scope, &parent, recorded, policy.max_depth)?;
            check_creation(batch, chain.ttl_limit(policy.ttl_seconds))?;
            chain.enforce_cap(c, &project, None, policy.max_active_children)?;
            return Ok(true);
        }
        Change::Create => {
            create(c, (&project, &scope, parent), actor, batch, policy)?;
            return Ok(true);
        }
    };
    let target = key(c, "agent", agent.as_str(), &scope, false)?;
    let row: Option<(i64, Option<i64>, i64, bool, i64)> = c
        .query_row(
            "SELECT s.last_seq, p.ephemeral_ttl_seconds, e.recorded_at_us,
           EXISTS(SELECT 1 FROM principals creator WHERE creator.project_id=p.project_id
             AND creator.principal_id=p.created_by AND creator.principal_kind='agent'),
           p.first_seq
         FROM principals p JOIN profiles s ON s.project_id=p.project_id AND s.agent_id=p.principal_id
         JOIN events e ON e.seq=p.first_seq WHERE p.project_id=? AND p.principal_id=?
           AND p.principal_kind='agent' AND p.retired_seq IS NULL",
            params![project, target],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
        )
        .optional()
        .map_err(sql)?;
    let Some((profile_seq, ttl, created, agent_created, registered)) = row else {
        return Err(refused(
            "delegated launch requires an active agent and saved profile",
        ));
    };
    let configured = i64::from(policy.ttl_seconds);
    let lifetime = match ttl {
        Some(seconds) => Some(seconds.min(configured)),
        None if agent_created => Some(configured),
        None => None,
    };
    if lifetime.is_some_and(|seconds| {
        recorded.saturating_sub(created) >= seconds.saturating_mul(1_000_000)
    }) {
        let mut error = refused("the delegated agent's lifetime has expired");
        error.remedy.text = "Start a new child for this work.".into();
        return Err(error);
    }
    let event = crate::read::load_event(c, profile_seq, info)?;
    if Some(event.revision) != policy.launch_profile {
        return Err(fail(
            StoreErrorCode::RevisionConflict,
            "the delegated launch profile changed before reservation",
        ));
    }
    let EventBody::ProfileSaved { profile, .. } = &event.body else {
        return Err(refused("the delegated launch profile is unavailable"));
    };
    let owner_seat = policy.allow_captain_owner_profiles
        && !profile.external
        && ttl.is_none()
        && !agent_created
        && crate::captain::active(c, &project, &scope)? == Some(Actor::Agent(actor.clone()))
        && owner_authored(c, info, &project, (agent, registered), &event)?;
    // An Owner-authored permanent seat launched by the current captain keeps
    // the profile the Owner saved and is not one of the captain's children.
    if !owner_seat {
        check_profile(profile)?;
        if target != parent {
            // A temporary launcher's helpers count against its whole tree.
            let chain = match crate::captain::agent_flags(c, &project, &parent)? {
                Some((_, true)) => walk(
                    c,
                    (&project, &scope),
                    &parent,
                    Some(recorded),
                    MAX_DELEGATION_DEPTH,
                )?,
                Some((_, false)) | None => lineage::Chain::root(parent),
            };
            chain.enforce_cap(c, &project, Some(&target), policy.max_active_children)?;
        }
    }
    // Session preparation separately checks the current creator/captain
    // control (or exact self authority) before committing any credentials.
    Ok(false)
}

/// `agent.create` from an agent: only a saved, unretired agent holding its
/// current create grant creates, never a temporary one.
fn create(
    c: &Connection,
    (project, scope, parent): (&[u8], &[u8], Vec<u8>),
    actor: &se_types::AgentId,
    batch: &AtomicBatch,
    policy: DelegatedWrite,
) -> StoreResult<()> {
    let grant = codec::encode(&GrantKey::AgentCanCreate(actor.clone()))?;
    let entitled: bool = c
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM principals p JOIN grants g ON g.principal_id=p.principal_id
             WHERE p.project_id=? AND p.principal_id=? AND p.principal_kind='agent'
              AND p.retired_seq IS NULL AND p.ephemeral_ttl_seconds IS NULL
              AND g.scope_key=? AND g.grant_key=? AND g.active=1)",
            params![project, parent, scope, grant],
            |row| row.get(0),
        )
        .map_err(sql)?;
    if !entitled {
        return Err(refused(
            "creation requires a current grant held by a saved, active agent",
        ));
    }
    check_creation(batch, policy.ttl_seconds)?;
    lineage::Chain::root(parent).enforce_cap(c, project, None, policy.max_active_children)
}

/// The project's Owner registered `agent` (at `seq`) as a permanent seat and
/// authored its `saved` profile, as `owner_authored_seat` decides.
fn owner_authored(
    c: &Connection,
    info: &StoreInfo,
    project: &[u8],
    (agent, seq): (&se_types::AgentId, i64),
    saved: &StoredEvent,
) -> StoreResult<bool> {
    let registration = crate::read::load_event(c, seq, info)?;
    let by = &registration.header.actor;
    let same = matches!(&registration.body, EventBody::PrincipalRegistered {
        principal: Actor::Agent(registered), ..
    } if registered == agent);
    Ok(same
        && crate::apply::project::is_owner(c, &registration.header, project)?
        && owner_authored_seat(
            by,
            (by, &registration.body),
            (&saved.header.actor, &saved.body),
        ))
}

fn change(batch: &AtomicBatch) -> StoreResult<Option<Change<'_>>> {
    let Some(request) = &batch.request else {
        return Ok(None);
    };
    // Follow-up capture and cleanup writes can retain the original operation
    // label. The authority check applies where the batch creates a principal
    // or reserves a provider session.
    let change = match request.intent.operation {
        operation @ ("agent.create" | "delegate.start")
            if batch.events.iter().any(|event| {
                matches!(
                    &event.body,
                    EventBody::PrincipalRegistered {
                        principal: Actor::Agent(_),
                        ..
                    }
                )
            }) =>
        {
            match operation {
                "delegate.start" => Change::Delegate,
                _ => Change::Create,
            }
        }
        "agent.launch" => {
            let mut prepared = batch.events.iter().filter_map(|event| {
                if let EventBody::SessionPrepared { agent, .. } = &event.body {
                    Some(agent)
                } else {
                    None
                }
            });
            let Some(agent) = prepared.next() else {
                return Ok(None);
            };
            if prepared.next().is_some() {
                return Err(refused(
                    "a delegated reservation prepares one agent session",
                ));
            }
            Change::Reserve(agent)
        }
        _ => return Ok(None),
    };
    Ok(Some(change))
}

/// One child and its profile, with a lifetime within `limit` seconds: the
/// configured TTL, lowered to the shortest remaining lifetime of any
/// temporary agent above it.
fn check_creation(batch: &AtomicBatch, limit: u32) -> StoreResult<()> {
    let (mut child, mut saved) = (None, None);
    for event in &batch.events {
        if let EventBody::PrincipalRegistered {
            principal: Actor::Agent(agent),
            ephemeral,
            ..
        } = &event.body
            && (child.replace(agent).is_some()
                || !ephemeral.is_some_and(|spec| spec.ttl_seconds > 0 && spec.ttl_seconds <= limit))
        {
            return Err(refused(&format!(
                "delegated creation requires one child with a lifetime of at most {limit}s, the configured TTL lowered to every temporary ancestor's remaining lifetime"
            )));
        }
        if let EventBody::ProfileSaved { agent, profile, .. } = &event.body {
            check_profile(profile)?;
            if saved.replace(agent).is_some() {
                return Err(refused("delegated creation requires one child profile"));
            }
        }
    }
    if child.is_none() || saved != child {
        return Err(refused(
            "delegated creation must save the new child's profile atomically",
        ));
    }
    Ok(())
}

fn check_profile(profile: &Profile) -> StoreResult<()> {
    if profile.external
        || profile.permission == PermissionProfile::NamedFullBypass
        || !profile.provider_settings.is_empty()
    {
        return Err(refused(
            "delegated profiles cannot be external, bypassed, or use custom provider settings",
        ));
    }
    Ok(())
}

fn refused(reason: &str) -> Box<StoreError> {
    let mut error = fail(StoreErrorCode::CreatorControlRefused, reason);
    error.remedy.text =
        "Use an allowed profile and a current create grant, or ask the project Owner to launch from their terminal.".into();
    error
}
