//! Name uniqueness, terminal retirement, and retired-target guards inside the writer transaction.
use super::{ApplyAuthority, Control, Ctx, invalid_transition, reference_missing, scope_mismatch};
use crate::{codec, error::*, identity, *};
use rusqlite::{Connection, OptionalExtension};

pub(crate) const RETIRED_REFUSAL: &str = "This temporary agent is retired; export its history with se handoff export --from <agent> and create a new agent with se agent add.";

pub(super) fn require_ephemeral_schema(info: &StoreInfo) -> StoreResult<()> {
    if info.schema_version < 17 {
        return Err(fail(
            StoreErrorCode::MigrationFailed,
            "ephemeral agent lifecycle requires schema 17; start se up for the verified migration",
        ));
    }
    Ok(())
}

pub(super) fn apply(
    x: &Ctx<'_>,
    body: EventBody<InputText>,
    authority: &ApplyAuthority<'_>,
) -> StoreResult<()> {
    use EventBody::*;
    match body {
        b @ PrincipalRegistered { .. } => register(x, b, authority),
        PrincipalRenamed {
            principal, name, ..
        } => rename(x, &principal, &name),
        PrincipalRoleUpdated {
            principal,
            name,
            role,
            ..
        } => update_role(x, &principal, &name, &role),
        AgentRetired {
            agent,
            final_session,
            ..
        } => retire(x, &agent, final_session.as_ref()),
        AgentMoved { agent, to, through } => super::moved::apply(x, &agent, &to, through),
        ProfileSaved { agent, profile, .. } => save_profile(x, &agent, &profile, authority),
        GrantRecorded {
            principal,
            key: grant,
            active,
            ..
        } => record_grant(x, &principal, &grant, active),
        _ => Err(invalid("principal apply dispatch")),
    }
}

pub(super) fn register(
    x: &super::Ctx<'_>,
    body: EventBody<InputText>,
    authority: &super::ApplyAuthority<'_>,
) -> StoreResult<()> {
    let (c, header, seq, revision) = (x.c, x.header, x.seq, x.revision);
    let EventBody::PrincipalRegistered {
        principal,
        kind,
        owner,
        created_by,
        name,
        role,
        ephemeral,
        ..
    } = body
    else {
        return Err(invalid("principal registration dispatch"));
    };
    if let Some(spec) = &ephemeral {
        require_ephemeral_schema(x.info)?;
        if !matches!(kind, PrincipalKind::Agent) || x.pk.is_none() {
            return Err(invalid("ephemeral registration requires a project agent"));
        }
        crate::delegation::check_lifetime(spec, header.actor == Actor::Human(owner.clone()))?;
        if let Some(worktree) = &spec.worktree {
            check_worktree(worktree)?;
        }
    }
    if name.is_empty() || name.len() > 64 {
        return Err(invalid("principal name bounds"));
    }
    if header.door != Door::Import {
        validate_role(&role)?;
    }
    if matches!(principal, Actor::Agent(_))
        && (!name.as_bytes()[0].is_ascii_alphanumeric()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" ._-".contains(&b)))
    {
        return Err(invalid("agent name grammar"));
    }
    if matches!(kind, PrincipalKind::Agent) != matches!(principal, Actor::Agent(_)) {
        return Err(invalid("principal kind differs from ID"));
    }
    name_available(c, &header.scope, &principal, &name)?;
    let a = x.actor(&principal)?;
    if matches!(principal, Actor::Agent(_)) {
        let collision: bool = c
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM owners WHERE human_id=?)",
                [&a],
                |r| crate::sql_value::value(r, 0),
            )
            .map_err(sql)?;
        if collision {
            return Err(fail(
                StoreErrorCode::EventIdConflict,
                "agent identity bytes collide with an existing human; allocate a fresh agent ID",
            ));
        }
    }
    let own = identity::key(c, "human", owner.as_str(), &[0], true)?;
    if x.pk.is_none() {
        if principal != Actor::Human(owner) || header.actor != principal || created_by.is_some() {
            return Err(invalid(
                "registry owner bootstrap requires self owner, no invented creator",
            ));
        }
        c.execute(
            "INSERT INTO owners(human_id,display_name,first_seq,revision,last_seq) VALUES(?,?,?,?,?)",
            crate::sql_value::sql_params![a, name, seq, revision, seq],
        )
        .map_err(sql)?;
    } else {
        require_creator(header, &owner, created_by.as_ref(), authority)?;
        let creator = created_by.as_ref().map(|a| x.actor(a)).transpose()?;
        insert_project_principal(
            c,
            x.info,
            ProjectPrincipal {
                project: x.project()?,
                key: &a,
                kind,
                owner: &own,
                creator,
                name: &name,
                seq,
                revision,
                ephemeral,
            },
        )?;
        c.execute(
            "INSERT INTO resume_heads(project_id,principal_id,unread_count,pending_effect_count,last_seq) VALUES(?,?,0,0,?)",
            crate::sql_value::sql_params![x.project()?, a, seq],
        )
        .map_err(sql)?;
    }
    Ok(())
}

/// Cleanup acts on this record alone, so it may only ever name a branch the
/// host makes for temporary agents and a complete commit ID. The name is also a
/// folder in Git's metadata, so it is one plain path part.
fn check_worktree(worktree: &DelegateWorktree) -> StoreResult<()> {
    let named = worktree
        .branch
        .strip_prefix(DELEGATE_BRANCH_PREFIX)
        .is_some_and(|name| {
            (1..=64).contains(&name.len())
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        });
    let commit = matches!(worktree.base_sha.len(), 40 | 64)
        && worktree.base_sha.bytes().all(|b| b.is_ascii_hexdigit());
    if !named || !commit {
        return Err(invalid(
            "a temporary agent's worktree needs a se/delegate/<name> branch and a full base commit ID",
        ));
    }
    Ok(())
}

/// The owner, an import, or the creator itself registers a project principal.
/// A validated remote delegation registers its worker under the anchor agent
/// whose launch consent admitted it.
fn require_creator(
    header: &EventHeader,
    owner: &se_types::HumanId,
    created_by: Option<&Actor>,
    authority: &super::ApplyAuthority<'_>,
) -> StoreResult<()> {
    let delegated = matches!(header.actor, Actor::Remote(_))
        && authority
            .remote_launch
            .is_some_and(crate::remote::LaunchAuthority::delegates);
    if header.door != Door::Import
        && header.actor != Actor::Human(owner.clone())
        && created_by != Some(&header.actor)
        && !delegated
    {
        return Err(fail(
            StoreErrorCode::CreatorControlRefused,
            "creator differs from admitted actor",
        ));
    }
    Ok(())
}

pub(super) struct ProjectPrincipal<'a> {
    pub(super) project: &'a [u8],
    pub(super) key: &'a [u8],
    pub(super) kind: PrincipalKind,
    pub(super) owner: &'a [u8],
    pub(super) creator: Option<Vec<u8>>,
    pub(super) name: &'a str,
    pub(super) seq: i64,
    pub(super) revision: u64,
    pub(super) ephemeral: Option<EphemeralSpec>,
}

pub(super) fn insert_project_principal(
    c: &Connection,
    info: &StoreInfo,
    row: ProjectPrincipal<'_>,
) -> StoreResult<()> {
    let kind_wire = if matches!(row.kind, PrincipalKind::Agent) {
        "agent"
    } else {
        "human"
    };
    if info.schema_version >= 17 {
        let (one_shot, ttl): (i64, Option<i64>) = match row.ephemeral {
            Some(spec) => (i64::from(spec.one_shot), Some(i64::from(spec.ttl_seconds))),
            None => (0, None),
        };
        c.execute(
            "INSERT INTO principals(project_id,principal_id,principal_kind,owner_id,created_by,display_name,first_seq,revision,last_seq,ephemeral_one_shot,ephemeral_ttl_seconds)
             VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            crate::sql_value::sql_params![
                row.project,
                row.key,
                kind_wire,
                row.owner,
                row.creator,
                row.name,
                row.seq,
                row.revision,
                row.seq,
                one_shot,
                ttl
            ],
        )
        .map_err(sql)?;
    } else {
        c.execute(
            "INSERT INTO principals(project_id,principal_id,principal_kind,owner_id,created_by,display_name,first_seq,revision,last_seq)
             VALUES(?,?,?,?,?,?,?,?,?)",
            crate::sql_value::sql_params![
                row.project,
                row.key,
                kind_wire,
                row.owner,
                row.creator,
                row.name,
                row.seq,
                row.revision,
                row.seq
            ],
        )
        .map_err(sql)?;
    }
    Ok(())
}

pub(super) fn refuse_retired(
    c: &Connection,
    info: &StoreInfo,
    project: &[u8],
    principal_key: &[u8],
) -> StoreResult<()> {
    if info.schema_version < 17 {
        return Ok(());
    }
    let retired: Option<Option<i64>> = c
        .query_row(
            "SELECT retired_seq FROM principals WHERE project_id=? AND principal_id=?",
            crate::sql_value::sql_params![project, principal_key],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql)?;
    match retired.flatten() {
        Some(closed) => Err(super::moved::closed_refusal(c, info, closed)),
        None => Ok(()),
    }
}

fn refuse_live_work(c: &Connection, project: &[u8], target: &[u8]) -> StoreResult<()> {
    if has_live_work(c, project, target)? {
        return Err(invalid_transition(
            "cannot retire an agent while it still has live sessions or unreleased processes",
        ));
    }
    Ok(())
}

/// Whether the agent has a prepared or active session, or a process whose
/// ownership is not released.
pub(super) fn has_live_work(c: &Connection, project: &[u8], target: &[u8]) -> StoreResult<bool> {
    let has_live_session: bool = c
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sessions WHERE project_id=? AND agent_id=? AND state IN ('prepared','active'))",
            crate::sql_value::sql_params![project, target],
            |r| r.get(0),
        )
        .map_err(sql)?;
    let has_unreleased_process: bool = c
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM processes h INDEXED BY processes_live JOIN process_data d ON d.event_seq=h.last_seq WHERE h.project_id=? AND d.principal_id=? AND h.ownership_released=0 AND h.state NOT IN ('exited','historical'))",
            crate::sql_value::sql_params![project, target],
            |r| r.get(0),
        )
        .map_err(sql)?;
    Ok(has_live_session || has_unreleased_process)
}

fn retire(
    x: &Ctx<'_>,
    agent: &se_types::AgentId,
    final_session: Option<&se_types::SessionId>,
) -> StoreResult<()> {
    let (c, header, scope, project, seq) = (x.c, x.header, x.s, x.project()?, x.seq);
    require_ephemeral_schema(x.info)?;
    let target = identity::key(c, "agent", agent.as_str(), scope, false)?;
    let row: Option<(Vec<u8>, Option<i64>, bool)> = c
        .query_row(
            "SELECT owner_id, retired_seq, ephemeral_one_shot, ephemeral_ttl_seconds FROM principals WHERE project_id=? AND principal_id=? AND principal_kind='agent'",
            crate::sql_value::sql_params![project, target],
            |r| {
                let one_shot: i64 = crate::sql_value::value(r, 2)?;
                let ttl: Option<i64> = r.get(3)?;
                Ok((
                    crate::sql_value::value(r, 0)?,
                    r.get(1)?,
                    one_shot != 0 || ttl.is_some(),
                ))
            },
        )
        .optional()
        .map_err(sql)?;
    let Some((owner_bytes, retired_seq, is_ephemeral)) = row else {
        return Err(reference_missing(
            "retirement target agent is not registered in this project",
        ));
    };
    if !is_ephemeral {
        return Err(invalid_transition(
            "only ephemeral temporary agents can be retired; saved seats remain permanent",
        ));
    }
    if retired_seq.is_some() {
        return Err(invalid_transition("agent is already retired"));
    }
    match &header.actor {
        Actor::Human(human) => {
            let actor_bytes = identity::key(c, "human", human.as_str(), &[0], false)?;
            if actor_bytes != owner_bytes {
                return Err(fail(
                    StoreErrorCode::CreatorControlRefused,
                    "only the project owner or direct creator with can-create may retire an agent",
                ));
            }
        }
        Actor::Agent(creator) => {
            crate::creator::require(c, project, scope, creator, &target, Control::Retire)?;
        }
        _ => {
            return Err(fail(
                StoreErrorCode::CreatorControlRefused,
                "only the project owner or direct creator with can-create may retire an agent",
            ));
        }
    }
    if let Some(session) = final_session {
        let session_key = identity::key(c, "session", session.as_str(), scope, false)?;
        let exists: bool = c
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sessions WHERE project_id=? AND agent_id=? AND session_id=?)",
                crate::sql_value::sql_params![project, target, session_key],
                |r| r.get(0),
            )
            .map_err(sql)?;
        if !exists {
            return Err(reference_missing(
                "final_session does not belong to this agent in this project",
            ));
        }
    }
    refuse_live_work(c, project, &target)?;
    // Intentionally update ONLY retired_seq — never advance principals.last_seq
    // or principals.revision so principal_metadata and existing readers stay intact.
    let changed = c
        .execute(
            "UPDATE principals SET retired_seq=? WHERE project_id=? AND principal_id=? AND retired_seq IS NULL",
            crate::sql_value::sql_params![seq, project, target],
        )
        .map_err(sql)?;
    if changed != 1 {
        return Err(invalid_transition("agent is already retired"));
    }
    crate::remote::helper_sender_retired(c, &header.scope, agent)
}

pub(crate) fn validate_role(role: &str) -> StoreResult<()> {
    if role.len() > 512 || role.contains('\0') || se_types::terminal::line(role) != role {
        return Err(invalid(
            "principal role must be single-line UTF-8 text of at most 512 bytes without control or BiDi characters",
        ));
    }
    Ok(())
}

pub(super) fn rename(x: &Ctx<'_>, principal: &Actor, name: &str) -> StoreResult<()> {
    if x.header.door != Door::Import && !x.owner()? {
        return Err(scope_mismatch("only the owner may rename a principal"));
    }
    name_available(x.c, &x.header.scope, principal, name)?;
    let actor = x.actor(principal)?;
    if x.header.door != Door::Import {
        refuse_retired(x.c, x.info, x.project()?, &actor)?;
    }
    x.c.execute(
        "UPDATE principals SET display_name=?,revision=?,last_seq=? WHERE project_id=? AND principal_id=?",
        crate::sql_value::sql_params![name, x.revision, x.seq, x.project()?, actor],
    ).map_err(sql)?;
    Ok(())
}

pub(super) fn update_role(
    x: &Ctx<'_>,
    principal: &Actor,
    name: &str,
    role: &str,
) -> StoreResult<()> {
    if x.header.door != Door::Import && !x.owner()? {
        return Err(scope_mismatch(
            "only the owner may change a principal's role",
        ));
    }
    if !matches!(principal, Actor::Agent(_)) {
        return Err(invalid("role update requires a project agent principal"));
    }
    validate_role(role)?;
    let actor = x.actor(principal)?;
    let project = x.project()?;
    if x.header.door != Door::Import {
        refuse_retired(x.c, x.info, project, &actor)?;
    }
    let current_name: Option<String> = x
        .c
        .query_row(
            "SELECT display_name FROM principals WHERE project_id=? AND principal_id=? AND principal_kind='agent'",
            crate::sql_value::sql_params![project, &actor],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql)?;
    let Some(current_name) = current_name else {
        return Err(reference_missing(
            "role update target agent is not registered in this project",
        ));
    };
    if current_name != name {
        return Err(invalid_transition(
            "role update display name differs from the current principal name",
        ));
    }
    x.c.execute(
        "UPDATE principals SET revision=?,last_seq=? WHERE project_id=? AND principal_id=?",
        crate::sql_value::sql_params![x.revision, x.seq, project, actor],
    )
    .map_err(sql)?;
    Ok(())
}

pub(super) fn save_profile(
    x: &Ctx<'_>,
    agent: &se_types::AgentId,
    profile: &Profile,
    authority: &ApplyAuthority<'_>,
) -> StoreResult<()> {
    profile
        .provider_settings
        .validate(profile.provider.into())
        .map_err(|_| invalid("invalid saved provider settings"))?;
    if matches!(profile.permission, PermissionProfile::NamedFullBypass)
        && profile.named_profile.is_empty()
    {
        return Err(invalid("bypass needs an explicit named profile"));
    }
    let a = identity::key(x.c, "agent", agent.as_str(), x.s, true)?;
    if x.header.door != Door::Import {
        refuse_retired(x.c, x.info, x.project()?, &a)?;
    }
    if x.header.door != Door::Import && !x.owner()? {
        let creator = match &x.header.actor {
            Actor::Agent(_) => authority.local_creation,
            Actor::Remote(_) => authority
                .remote_launch
                .is_some_and(crate::remote::LaunchAuthority::delegates),
            Actor::Human(_) | Actor::Guest | Actor::Chief(_) => false,
        };
        let created_here: bool =
            x.c.query_row(
                "SELECT EXISTS(SELECT 1 FROM principals p
                JOIN events registration ON registration.seq=p.first_seq
                JOIN events saving ON saving.seq=?
                WHERE p.project_id=? AND p.principal_id=?
                AND registration.operation_id=saving.operation_id)",
                rusqlite::params![x.seq, x.project()?, &a],
                |row| row.get(0),
            )
            .map_err(sql)?;
        if !creator || !created_here || profile.external {
            return Err(scope_mismatch(
                "only the owner may change a saved profile; creators may set a non-external profile within their ceiling during registration",
            ));
        }
    }
    x.c.execute(
        "INSERT INTO profiles(project_id,agent_id,revision,last_seq) VALUES(?,?,?,?) ON CONFLICT(project_id,agent_id)
                DO UPDATE SET revision=excluded.revision,last_seq=excluded.last_seq WHERE profiles.revision=excluded.revision-1",
        crate::sql_value::sql_params![x.project()?, a, x.revision, x.seq],
    )
    .map_err(sql)?;
    Ok(())
}
pub(super) fn record_grant(
    x: &Ctx<'_>,
    principal: &Actor,
    grant: &GrantKey,
    active: bool,
) -> StoreResult<()> {
    if !x.owner()? {
        return Err(fail(
            StoreErrorCode::CreatorControlRefused,
            "only owner may change grants",
        ));
    }
    if let Actor::Agent(agent) = principal {
        super::moved::refuse(x, agent)?;
    }
    x.c.execute(
        "INSERT INTO grants(scope_key,principal_id,grant_key,revision,last_seq,active) VALUES(?,?,?,?,?,?)
                ON CONFLICT(scope_key,principal_id,grant_key) DO UPDATE SET revision=excluded.revision,last_seq=excluded.last_seq,active=excluded.active
                WHERE grants.revision=excluded.revision-1",
        crate::sql_value::sql_params![x.s, x.actor(principal)?, codec::encode(grant)?, x.revision, x.seq, active],
    )
    .map_err(sql)?;
    Ok(())
}

pub(super) fn name_available(
    c: &Connection,
    scope: &Scope,
    principal: &Actor,
    name: &str,
) -> StoreResult<()> {
    let Scope::Project(project) = scope else {
        return Ok(());
    };
    let key = identity::scope_key(c, scope, false)?;
    let existing: Option<Vec<u8>> = c
        .query_row(
            "SELECT principal_id FROM principals WHERE project_id=? AND display_name=?",
            crate::sql_value::sql_params![crate::connection::project_id(c, scope, false)?, name],
            |row| crate::sql_value::value(row, 0),
        )
        .optional()
        .map_err(sql)?;
    if let Some(existing) = existing {
        let existing = identity::actor(c, &existing, &key)?;
        if existing != *principal {
            let mut error = fail(
                StoreErrorCode::AlreadyExists,
                "a principal already has this name in the selected project",
            );
            error.detail = StoreDetail::PrincipalNameConflict {
                project: project.clone(),
                name: name.into(),
                existing,
            };
            error.remedy.text = "Choose another name, or use the existing principal.".into();
            return Err(error);
        }
    }
    Ok(())
}
