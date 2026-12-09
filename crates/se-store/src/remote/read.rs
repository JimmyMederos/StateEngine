use super::*;
use se_types::{
    ProjectId,
    remote::{RemoteAttribution, RemoteDeviceId, RemoteGrantId, RemotePrincipalId},
};

pub(crate) fn grant(c: &Connection, id: &RemoteGrantId) -> StoreResult<Option<GrantRecord>> {
    let mut query = c.prepare_cached(
        "SELECT principal_id,device_id,credential_sha256,host,store_id,subject,scope,issued_at_us,authority_revision,state,last_use_at_us,expires_at_us,lease_revision FROM remote_grants WHERE grant_id=?",
    ).map_err(sql)?;
    let mut rows = query.query([key(id.as_str())?]).map_err(sql)?;
    let Some(row) = rows.next().map_err(sql)? else {
        return Ok(None);
    };
    let identity = |column: usize| row.get::<_, [u8; 16]>(column).map_err(sql);
    let json = |column: usize| row.get::<_, String>(column).map_err(sql);
    let revision = |column: usize| {
        crate::codec::revision(
            u64::try_from(row.get::<_, i64>(column).map_err(sql)?).map_err(invalid)?,
        )
    };
    Ok(Some(GrantRecord {
        grant: id.clone(),
        principal: RemotePrincipalId::from_bytes(identity(0)?).map_err(invalid)?,
        device: RemoteDeviceId::from_bytes(identity(1)?).map_err(invalid)?,
        credential_sha256: decode(json(2)?)?,
        host: decode(json(3)?)?,
        store: StoreId::from_bytes(identity(4)?).map_err(invalid)?,
        subject: decode(json(5)?)?,
        scope: decode(json(6)?)?,
        issued_at_us: row.get(7).map_err(sql)?,
        authority_revision: revision(8)?,
        state: match json(9)?.as_str() {
            "active" => GrantState::Active,
            "revoked" => GrantState::Revoked,
            _ => return Err(invalid("grant state")),
        },
        last_use_at_us: row.get(10).map_err(sql)?,
        expires_at_us: row.get(11).map_err(sql)?,
        lease_revision: revision(12)?,
    }))
}

/// Validate the current machine, source, and project admission in this write pin.
pub(super) fn grant_for(
    c: &Connection,
    batch: &AtomicBatch,
    info: &StoreInfo,
    now: i64,
    stamp: &RemoteAttribution,
    project: &ProjectId,
) -> StoreResult<GrantRecord> {
    let grant = grant_for_source(c, info, now, stamp)?;
    if batch.admission.actor != Actor::Remote(grant.principal.clone())
        || batch.admission.session.is_some()
        || batch.admission.scope != Scope::Project(project.clone())
    {
        return Err(denied());
    }
    super::admit_source(c, stamp.source.as_ref())?;
    Ok(grant)
}

/// Check the current machine and its asserted source host under the SQLite pin.
pub(super) fn grant_for_source(
    c: &Connection,
    info: &StoreInfo,
    now: i64,
    stamp: &RemoteAttribution,
) -> StoreResult<GrantRecord> {
    let grant = grant(c, &stamp.grant)?.ok_or_else(denied)?;
    if grant.state != GrantState::Active
        || grant.expires_at_us <= now
        || grant.store != info.id
        || stamp.store != info.id
        || stamp.host != grant.host
        || stamp.principal != grant.principal
        || stamp.device != grant.device
        || stamp.authority_revision != grant.authority_revision.value.get()
        || !grant.subject.admits_source(stamp.source.as_ref())
    {
        return Err(denied());
    }
    Ok(grant)
}
