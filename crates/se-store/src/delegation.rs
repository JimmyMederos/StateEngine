//! Checks that must see the same SQLite write transaction as agent creation or launch.
use crate::{
    codec,
    connection::project_id,
    error::*,
    identity::{key, scope_key},
    *,
};
use rusqlite::{Connection, OptionalExtension, params};

enum Change<'a> {
    Register,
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
    {
        return Err(refused("invalid delegated write limits"));
    }
    let project = project_id(c, &batch.admission.scope, false)?;
    let scope = scope_key(c, &batch.admission.scope, false)?;
    let parent = key(c, "agent", actor.as_str(), &scope, false)?;
    let Change::Reserve(agent) = change else {
        let grant = codec::encode(&GrantKey::AgentCanCreate(actor.clone()))?;
        let entitled: bool = c.query_row(
            "SELECT EXISTS(SELECT 1 FROM principals p JOIN grants g ON g.principal_id=p.principal_id
             WHERE p.project_id=? AND p.principal_id=? AND p.principal_kind='agent'
              AND p.retired_seq IS NULL AND p.ephemeral_ttl_seconds IS NULL
              AND g.scope_key=? AND g.grant_key=? AND g.active=1)",
            params![project, parent, scope, grant],
            |row| row.get(0),
        ).map_err(sql)?;
        if !entitled {
            return Err(refused(
                "creation requires a current grant held by a saved, active agent",
            ));
        }
        check_creation(batch, policy)?;
        enforce_cap(c, &project, &parent, None, policy.max_active_children)?;
        return Ok(true);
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
            enforce_cap(
                c,
                &project,
                &parent,
                Some(&target),
                policy.max_active_children,
            )?;
        }
    }
    // Session preparation separately checks the current creator/captain
    // control (or exact self authority) before committing any credentials.
    Ok(false)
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
        "agent.create" | "delegate.start"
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
            Change::Register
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

fn check_creation(batch: &AtomicBatch, policy: DelegatedWrite) -> StoreResult<()> {
    let (mut child, mut saved) = (None, None);
    for event in &batch.events {
        if let EventBody::PrincipalRegistered {
            principal: Actor::Agent(agent),
            ephemeral,
            ..
        } = &event.body
            && (child.replace(agent).is_some()
                || !ephemeral.is_some_and(|spec| {
                    spec.ttl_seconds > 0 && spec.ttl_seconds <= policy.ttl_seconds
                }))
        {
            return Err(refused(
                "delegated creation requires one child with a bounded lifetime",
            ));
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

fn enforce_cap(
    c: &Connection,
    project: &[u8],
    parent: &[u8],
    exclude: Option<&[u8]>,
    cap: u32,
) -> StoreResult<()> {
    let active: u32 = c
        .query_row(
            "SELECT COUNT(*) FROM principals p WHERE p.project_id=?1 AND p.created_by=?2
         AND p.retired_seq IS NULL AND (?3 IS NULL OR p.principal_id<>?3)
         AND (p.ephemeral_ttl_seconds IS NOT NULL OR EXISTS(
             SELECT 1 FROM sessions s WHERE s.project_id=p.project_id AND s.agent_id=p.principal_id
              AND s.state IN ('prepared','active')))",
            params![project, parent, exclude],
            |row| row.get(0),
        )
        .map_err(sql)?;
    if active >= cap {
        let mut error = refused(&format!(
            "the creator has {active} active children (limit {cap})"
        ));
        error.remedy.text =
            "Wait for a child to finish or cancel a temporary child you control.".into();
        return Err(error);
    }
    Ok(())
}

fn refused(reason: &str) -> Box<StoreError> {
    let mut error = fail(StoreErrorCode::CreatorControlRefused, reason);
    error.remedy.text =
        "Use an allowed profile and a current create grant, or ask the project Owner to launch from their terminal.".into();
    error
}
