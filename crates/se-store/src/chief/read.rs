//! Coordination reads: the Owner's view of the home and attachments, and the
//! attachment check every Chief of Staff snapshot passes before it opens.
use crate::contract::chief::{
    Attachment, AttachmentState, ChiefAgent, Coordination, CoordinationHome,
};
use crate::{error::*, identity, *};
use rusqlite::{Connection, OptionalExtension};
use se_types::Read;

/// Attachments read in one pass; more is reported, never truncated.
const ATTACHMENT_LIMIT: usize = 1024;

/// The coordination home's Owner when `scope` is the coordination home itself.
pub(crate) fn coordination_home_owner(
    db: &Connection,
    schema: u32,
    scope: &ReadScope,
) -> StoreResult<Option<se_types::HumanId>> {
    if schema < super::SCHEMA {
        return Ok(None);
    }
    let Scope::Project(project) = &scope.admission.scope else {
        return Ok(None);
    };
    let project_key = identity::key(db, "project", project.as_str(), &[0], false)?;
    if !super::is_home(db, &project_key)? {
        return Ok(None);
    }
    crate::apply::project::owner(db, &project_key)?
        .map(|owner| owner.parse().map_err(invalid))
        .transpose()
}

/// Check whether `selector` aims at the Chief of Staff attached to `scope`'s project.
/// Non-owner callers only match generic labels (`chief` / `chief of staff`) so
/// agents in an attached project cannot probe the coordination home's private
/// Chief display name or agent ID.
pub(crate) fn matches_attached_chief(
    db: &Connection,
    schema: u32,
    scope: &ReadScope,
    selector: &str,
) -> StoreResult<crate::AttachedChiefMatch> {
    use crate::AttachedChiefMatch;
    if schema < super::SCHEMA {
        return Ok(AttachedChiefMatch::NoMatch { attached: false });
    }
    let Scope::Project(project) = &scope.admission.scope else {
        return Ok(AttachedChiefMatch::NoMatch { attached: false });
    };
    let project_key = identity::key(db, "project", project.as_str(), &[0], false)?;
    let Some((home, Some(chief_bytes))) = super::home(db)? else {
        return Ok(AttachedChiefMatch::NoMatch { attached: false });
    };
    if project_key == home {
        return Ok(AttachedChiefMatch::NoMatch { attached: false });
    }
    let attached: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM coordination_attachments WHERE project_id=? AND home_id=? AND state='attached')",
            rusqlite::params![project_key, home],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if !attached {
        return Ok(AttachedChiefMatch::NoMatch { attached: false });
    }
    let generic =
        selector.eq_ignore_ascii_case("chief") || selector.eq_ignore_ascii_case("chief of staff");
    let is_owner = matches!(scope.visibility, Visibility::Owner)
        && matches!(scope.admission.actor, Actor::Human(_))
        && scope.admission.session.is_none();
    if !is_owner {
        return Ok(if generic {
            AttachedChiefMatch::Matched { owner_target: None }
        } else {
            AttachedChiefMatch::NoMatch { attached: true }
        });
    }
    let mut home_scope = vec![1];
    home_scope.extend_from_slice(&home);
    let wire = identity::wire(db, "agent", &chief_bytes, &home_scope)?;
    let name: String = db
        .query_row(
            "SELECT display_name FROM principals WHERE project_id=? AND principal_id=?",
            rusqlite::params![home, chief_bytes],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if generic || selector == wire || name.eq_ignore_ascii_case(selector) {
        Ok(AttachedChiefMatch::Matched {
            owner_target: Some((project_id(db, &home)?, name)),
        })
    } else {
        Ok(AttachedChiefMatch::NoMatch { attached: true })
    }
}

/// A Chief of Staff snapshot opens only on a project attached right now.
pub(crate) fn require_reader(db: &Connection, scope: &ReadScope) -> StoreResult<()> {
    let Visibility::Chief(chief) = &scope.visibility else {
        return Ok(());
    };
    let project = identity::project(&scope.admission.scope)?;
    let project = identity::key(db, "project", project.as_str(), &[0], false)?;
    super::require_attached(db, chief, &project)
}

/// Every coordination fact, for the Owner without a session only.
pub(crate) fn coordination(
    db: &Connection,
    schema: u32,
    scope: &ReadScope,
) -> StoreResult<Read<Coordination>> {
    if !matches!(scope.visibility, Visibility::Owner)
        || !matches!(scope.admission.actor, Actor::Human(_))
        || scope.admission.session.is_some()
    {
        return Err(fail(
            StoreErrorCode::ScopeMismatch,
            "coordination facts are owner-only",
        ));
    }
    if schema < super::SCHEMA {
        return Ok(Read::Unknown {
            what: "The Chief of Staff needs a store upgrade; run se up for this data home, then retry.".into(),
        });
    }
    let home = match super::home(db)? {
        None => None,
        Some((project, chief)) => Some(home_record(db, &project, chief.as_deref())?),
    };
    let mut query = db
        .prepare("SELECT project_id,state,revision FROM coordination_attachments ORDER BY project_id LIMIT ?")
        .map_err(sql)?;
    let rows = query
        .query_map([ATTACHMENT_LIMIT as i64 + 1], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })
        .map_err(sql)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sql)?;
    if rows.len() > ATTACHMENT_LIMIT {
        return Ok(Read::Unknown {
            what: format!(
                "more than {ATTACHMENT_LIMIT} project attachments; the list is incomplete"
            ),
        });
    }
    let attachments = rows
        .into_iter()
        .map(|(project, state, revision)| {
            Ok(Attachment {
                project: project_id(db, &project)?,
                state: match state.as_str() {
                    "attached" => AttachmentState::Attached,
                    "revoked" => AttachmentState::Revoked,
                    _ => return Err(fail(StoreErrorCode::Unreadable, "unknown attachment state")),
                },
                revision: crate::codec::revision(u64::try_from(revision).map_err(invalid)?)?,
            })
        })
        .collect::<StoreResult<Vec<_>>>()?;
    Ok(Read::Present {
        value: Coordination { home, attachments },
    })
}

fn project_id(db: &Connection, bytes: &[u8]) -> StoreResult<se_types::ProjectId> {
    identity::project_from_key(db, bytes)
}

fn home_record(
    db: &Connection,
    project: &[u8],
    chief: Option<&[u8]>,
) -> StoreResult<CoordinationHome> {
    type Row = (String, i64, Vec<u8>, i64, Option<String>);
    let (name, revision, created, created_at_us, created_key): Row = db
        .query_row(
            "SELECT json_extract(a.facts,'$.name'), h.revision, e.event_id, e.recorded_at_us, o.request_key FROM coordination_home h JOIN projects p ON p.project_id=h.project_id JOIN aux_data a ON a.event_seq=p.first_seq JOIN events e ON e.seq=p.first_seq LEFT JOIN operations o ON o.operation_id=e.operation_id AND o.erased=0 WHERE h.project_id=?",
            [project],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .map_err(sql)?;
    let mut scope = vec![1];
    scope.extend_from_slice(project);
    let chief = chief
        .map(|bytes| {
            let name: String = db
                .query_row(
                    "SELECT display_name FROM principals WHERE project_id=? AND principal_id=?",
                    rusqlite::params![project, bytes],
                    |r| r.get(0),
                )
                .map_err(sql)?;
            let provider: Option<String> = db
                .query_row(
                    "SELECT json_extract(a.facts,'$.profile.provider') FROM profiles f JOIN aux_data a ON a.event_seq=f.last_seq WHERE f.project_id=? AND f.agent_id=?",
                    rusqlite::params![project, bytes],
                    |r| r.get(0),
                )
                .optional()
                .map_err(sql)?
                .flatten();
            let provider = provider
                .map(|value| serde_json::from_value(serde_json::Value::String(value)))
                .transpose()
                .map_err(invalid)?;
            let wire = identity::wire(db, "agent", bytes, &scope)?;
            Ok::<_, Box<StoreError>>(ChiefAgent {
                agent: identity::decode_agent(db, wire, &scope)?,
                name,
                provider,
            })
        })
        .transpose()?;
    Ok(CoordinationHome {
        project: project_id(db, project)?,
        name,
        chief,
        revision: crate::codec::revision(u64::try_from(revision).map_err(invalid)?)?,
        created: identity::wire(db, "event", &created, &scope)?
            .try_into()
            .map_err(invalid)?,
        created_at_us,
        created_key: created_key
            .map(se_types::IdempotencyKey::new)
            .transpose()
            .map_err(invalid)?,
    })
}
