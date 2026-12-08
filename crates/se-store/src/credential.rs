use crate::{error::*, identity, *};
use se_types::Read;

/// Credential lookups read only a store outside maintenance.
fn ready(info: &StoreInfo) -> StoreResult<()> {
    if info.state != StoreState::Ready {
        return Err(fail(
            StoreErrorCode::NotReady,
            "credential lookup store is in maintenance",
        ));
    }
    Ok(())
}
pub(crate) fn read_at(
    c: &rusqlite::Connection,
    info: &StoreInfo,
    hash: [u8; 32],
) -> StoreResult<Read<CredentialRecord>> {
    ready(info)?;
    let mut q=c.prepare("SELECT c.credential_id,c.project_id,c.session_id,c.purpose,c.expires_at_us,c.activation_deadline_us,c.state,c.revision,s.agent_id,coalesce(s.state='active',0) FROM credentials c LEFT JOIN sessions s ON s.project_id=c.project_id AND s.session_id=c.session_id WHERE c.secret_sha256=?").map_err(sql)?;
    let mut rows = q.query([hash.as_slice()]).map_err(sql)?;
    let value = if let Some(row) = rows.next().map_err(sql)? {
        let project: Vec<u8> = row.get(1).map_err(sql)?;
        let scope = [&[1u8][..], project.as_slice()].concat();
        let identities = identity::registered_ids(c, &scope);
        let agent: Option<Vec<u8>> = row.get(8).map_err(sql)?;
        let agent = agent.ok_or_else(|| {
            fail(
                StoreErrorCode::ProjectionInconsistent,
                "credential session head absent",
            )
        })?;
        let state = match row.get::<_, String>(6).map_err(sql)?.as_str() {
            "prepared" => CredentialState::Prepared,
            "active" => CredentialState::Active,
            "revoked" => CredentialState::Revoked,
            _ => return Err(fail(StoreErrorCode::Unreadable, "credential state invalid")),
        };
        Read::Present {
            value: CredentialRecord {
                credential: crate::codec::capture::record(row.get(0).map_err(sql)?)?,
                project: se_types::ProjectId::from_registered_legacy(
                    identity::wire(c, "project", &project, &[0])?,
                    &identities,
                )
                .map_err(invalid)?,
                agent: se_types::AgentId::from_registered_legacy(
                    identity::wire(c, "agent", &agent, &scope)?,
                    &identities,
                )
                .map_err(invalid)?,
                session: se_types::SessionId::from_registered_legacy(
                    identity::wire(
                        c,
                        "session",
                        &row.get::<_, Vec<u8>>(2).map_err(sql)?,
                        &scope,
                    )?,
                    &identities,
                )
                .map_err(invalid)?,
                purpose: row.get(3).map_err(sql)?,
                expires_at_us: row.get(4).map_err(sql)?,
                activation_deadline_us: row.get(5).map_err(sql)?,
                state,
                session_active: row.get(9).map_err(sql)?,
                revision: crate::codec::revision(crate::sql_value::value(row, 7).map_err(sql)?)?,
            },
        }
    } else {
        Read::Absent {
            checked: "credential hash absent in finite store snapshot".into(),
        }
    };
    drop(rows);
    drop(q);
    Ok(value)
}
/// Whether a later launch was prepared for this credential's agent after its
/// session: a still-prepared credential is then no longer the current launch.
pub(crate) fn superseded_at(
    c: &rusqlite::Connection,
    info: &StoreInfo,
    hash: [u8; 32],
) -> StoreResult<bool> {
    ready(info)?;
    c.query_row("SELECT EXISTS(SELECT 1 FROM credentials c JOIN sessions s ON s.project_id=c.project_id AND s.session_id=c.session_id JOIN sessions later ON later.project_id=s.project_id AND later.agent_id=s.agent_id AND later.first_seq>s.first_seq WHERE c.secret_sha256=?)",[hash.as_slice()],|r|r.get(0)).map_err(sql)
}

/// Whether this credential's agent, in any of its sessions, has a process
/// whose stop reconciliation could not prove and the owner has not released:
/// every credential of that agent stays fenced, a successor launch included.
pub(crate) fn stop_unproved_at(
    c: &rusqlite::Connection,
    info: &StoreInfo,
    hash: [u8; 32],
) -> StoreResult<bool> {
    ready(info)?;
    c.query_row("SELECT EXISTS(SELECT 1 FROM credentials c JOIN sessions s ON s.project_id=c.project_id AND s.session_id=c.session_id JOIN processes p INDEXED BY processes_live ON p.project_id=c.project_id AND p.state='stop-unproved' AND p.ownership_released=0 AND p.state NOT IN ('exited','historical') JOIN process_data d ON d.event_seq=p.last_seq AND d.principal_id=s.agent_id WHERE c.secret_sha256=?)",[hash.as_slice()],|r|r.get(0)).map_err(sql)
}
