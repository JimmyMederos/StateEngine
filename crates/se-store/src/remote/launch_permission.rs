//! Native Owner consent for one paired machine and one saved destination agent.
use super::*;
use se_types::{Read, remote::*};
use sha2::{Digest, Sha256};

/// The review of `profile`, saved at `revision`, with the access and preset
/// this machine's configuration resolves for it, sealed by a digest of all of
/// them: any later profile save or configuration change yields another review.
pub fn launch_review(
    revision: Revision,
    profile: &Profile,
    access: LaunchAccess,
    preset: LaunchPreset,
) -> StoreResult<LaunchReview> {
    let sealed = serde_json::to_vec(&(
        "remote-launch-review/v1",
        revision.value.get(),
        profile,
        access,
        preset,
    ))
    .map_err(invalid)?;
    Ok(LaunchReview {
        profile: revision.value.get(),
        access,
        preset,
        digest: se_types::hex_lower(&Sha256::digest(sealed)),
    })
}

pub(super) fn permission(
    c: &Connection,
    grant: &RemoteGrantId,
    target: &RemoteTarget,
) -> StoreResult<Option<LaunchPermission>> {
    c.query_row(
        "SELECT allowed,revision,last_seq FROM remote_launch_permissions WHERE grant_id=? AND target=?",
        rusqlite::params![key(grant.as_str())?, encode(target)?],
        |r| Ok((r.get::<_, bool>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)),
    )
    .optional()
    .map_err(sql)?
    .map(|(allowed, revision, seq)| {
        Ok(LaunchPermission {
            grant: grant.clone(),
            target: target.clone(),
            allowed,
            revision: crate::codec::revision(u64::try_from(revision).map_err(invalid)?)?,
            reviewed: if allowed { allowed_review(c, seq)? } else { None },
        })
    })
    .transpose()
}

/// The review the Owner's allow at `seq` covers.
fn allowed_review(c: &Connection, seq: i64) -> StoreResult<Option<LaunchReview>> {
    let info = crate::connection::info(c)?;
    match crate::codec::event::load_event(c, seq, &info)?.body {
        EventBody::RemoteSecurity {
            transition: SecurityTransition::LaunchPermission { change },
        } => Ok(change.reviewed),
        _ => Err(invalid("launch consent names an event of another kind")),
    }
}

pub(super) fn revision(
    c: &Connection,
    grant: &RemoteGrantId,
    target: &RemoteTarget,
) -> StoreResult<u64> {
    permission(c, grant, target)?.map_or(Ok(1), |record| {
        record
            .revision
            .value
            .get()
            .checked_add(1)
            .filter(|r| *r <= i64::MAX as u64)
            .ok_or_else(|| invalid("launch permission revision exhausted"))
    })
}

pub(super) fn apply(
    c: &Connection,
    change: LaunchPermissionChange,
    seq: i64,
    revision: u64,
    now: i64,
) -> StoreResult<()> {
    if crate::connection::info(c)?.schema_version < 11
        || permission(c, &change.grant, &change.target)?.map(|p| p.revision) != change.expected
    {
        return Err(denied());
    }
    let grant = read::grant(c, &change.grant)?.ok_or_else(denied)?;
    if change.allowed {
        if grant.state != GrantState::Active || grant.expires_at_us <= now {
            return Err(denied());
        }
        require_saved_target(c, &change.target)?;
        let info = crate::connection::info(c)?;
        require_current(c, &info, &change.target, change.reviewed.as_ref())?;
    }
    c.execute("INSERT INTO remote_launch_permissions(grant_id,target,allowed,revision,last_seq) VALUES(?,?,?,?,?) ON CONFLICT(grant_id,target) DO UPDATE SET allowed=excluded.allowed,revision=excluded.revision,last_seq=excluded.last_seq",
        rusqlite::params![key(change.grant.as_str())?,encode(&change.target)?,change.allowed,i64::try_from(revision).map_err(invalid)?,seq]).map_err(sql)?;
    Ok(())
}

/// `review` describes `target`'s current saved profile: its revision, and a
/// digest over that profile with the access and preset the caller resolved
/// from this machine's current configuration.
fn require_current(
    c: &Connection,
    info: &StoreInfo,
    target: &RemoteTarget,
    review: Option<&LaunchReview>,
) -> StoreResult<()> {
    let (revision, profile) = super::delegate::saved_profile(c, info, target)?;
    let current = review
        .map(|review| launch_review(revision, &profile, review.access, review.preset))
        .transpose()?;
    if current.is_none() || current.as_ref() != review {
        return Err(fail(
            StoreErrorCode::RevisionConflict,
            "the destination agent's saved launch profile or its permissions changed after they were shown to its Owner; review them again with se remote permissions --name <saved-alias> --launch in a terminal",
        ));
    }
    Ok(())
}

/// Consent covers exactly the review its Owner allowed. The launch's review,
/// resolved from this machine's current configuration, must describe the
/// consented agent's current saved profile and equal the allowed one, so a
/// later profile save or configuration change needs the Owner's fresh consent.
pub(super) fn require_reviewed(
    c: &Connection,
    info: &StoreInfo,
    permission: &LaunchPermission,
    review: Option<&LaunchReview>,
) -> StoreResult<()> {
    let stale = || {
        fail(
            StoreErrorCode::ScopeMismatch,
            "the destination agent's saved launch profile or its effective permissions changed after its Owner allowed this paired machine to start it; the Owner must review them and allow it again with se remote permissions --name <saved-alias> --launch in a terminal",
        )
    };
    if review.is_none() || permission.reviewed.as_ref() != review {
        return Err(stale());
    }
    require_current(c, info, &permission.target, review).map_err(|_| stale())
}

pub(super) fn require_saved_target(c: &Connection, target: &RemoteTarget) -> StoreResult<()> {
    let (project, agent) = super::delegate::principal_key(c, &target.project, &target.agent)?;
    // The coordination home's agents are never remote launch targets.
    let home = crate::chief::not_home_at(c, "p.project_id")?;
    let known:bool=c.query_row(&format!("SELECT EXISTS(SELECT 1 FROM principals a JOIN projects p USING(project_id) JOIN profiles f ON f.project_id=a.project_id AND f.agent_id=a.principal_id WHERE a.project_id=? AND a.principal_id=? AND a.principal_kind='agent' AND p.state='active'{home})"),
        rusqlite::params![project,agent],|r|r.get(0)).map_err(sql)?;
    if !known {
        return Err(fail(
            StoreErrorCode::ScopeMismatch,
            "launch requires an existing destination agent with a saved profile in an active project; its Owner must choose it with se remote permissions --name <saved-alias> --launch in a terminal",
        ));
    }
    Ok(())
}

impl ReadPhase {
    /// `target`'s current saved profile and its revision, which an Owner's
    /// allow must have reviewed under this machine's configuration.
    pub fn remote_launch_profile(&self, target: &RemoteTarget) -> StoreResult<(Revision, Profile)> {
        ready(&self.info)?;
        require_saved_target(&self.db, target)?;
        super::delegate::saved_profile(&self.db, &self.info, target)
    }

    pub fn remote_launch_permission(
        &self,
        grant: &RemoteGrantId,
        target: &RemoteTarget,
    ) -> StoreResult<Read<LaunchPermission>> {
        ready(&self.info)?;
        if self.info.schema_version < 11 {
            return Ok(Read::Absent {
                checked: "this store predates explicit remote launch consent".into(),
            });
        }
        Ok(match permission(&self.db, grant, target)? {
            Some(value) => Read::Present { value },
            None => Read::Absent {
                checked:
                    "the Owner has not allowed this paired machine to launch this destination agent"
                        .into(),
            },
        })
    }
}
