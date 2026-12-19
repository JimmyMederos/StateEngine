//! Fresh Owner consent precedes native creation; C1 records the accepted lifecycle.
use super::*;

pub(crate) fn validate_launch(
    c: &Connection,
    batch: &AtomicBatch,
    info: &StoreInfo,
    now: i64,
) -> StoreResult<bool> {
    let records: Vec<_> = batch
        .events
        .iter()
        .filter_map(|event| match &event.body {
            EventBody::RemoteLaunchAttributed { record } => Some(record),
            _ => None,
        })
        .collect();
    if info.schema_version < 11 {
        return if records.is_empty() {
            Ok(false)
        } else {
            Err(denied())
        };
    }
    if records.is_empty() {
        return super::launch_continue::validate(c, batch);
    }
    if records.len() != 1
        || batch.request.is_none()
        || !matches!(
            batch.events.last().map(|event| &event.body),
            Some(EventBody::RemoteLaunchAttributed { .. })
        )
    {
        return Err(denied());
    }
    let record = records[0];
    // A delegated worker starts under its anchor's consent, never its own.
    let consent = record.delegated_from.as_ref().unwrap_or(&record.target);
    let grant = consented(c, batch, info, now, &record.attribution, consent)?;
    if let Some(anchor) = &record.delegated_from {
        super::delegate::require_worker(c, info, &grant, anchor, &record.target)?;
    }
    launch_permission::require_saved_target(c, &record.target)?;
    if record.attribution.source.is_some() {
        require_remote_child(&super::delegate::saved_profile(c, info, &record.target)?)?;
    }
    let (project, agent) =
        super::delegate::principal_key(c, &record.target.project, &record.target.agent)?;
    let profile: i64 = c
        .query_row(
            "SELECT revision FROM profiles WHERE project_id=? AND agent_id=?",
            rusqlite::params![project, agent],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if u64::try_from(profile).ok() != Some(record.expected_profile.value.get()) {
        return Err(fail(
            StoreErrorCode::RevisionConflict,
            "the saved launch profile changed before native creation; review the updated profile with se remote permissions --name <saved-alias> --launch in a terminal, then submit a new launch key",
        ));
    }
    let mut sessions = 0;
    let mut processes = 0;
    for event in &batch.events {
        if event.header.door != Door::Host {
            return Err(denied());
        }
        match &event.body {
            EventBody::SessionPrepared { session, agent, .. }
                if session == &record.session && agent == &record.target.agent =>
            {
                sessions += 1
            }
            EventBody::ProcessRegistered { identity, .. }
                if identity.record == record.lifecycle
                    && identity.principal == Actor::Agent(record.target.agent.clone())
                    && identity.session.as_ref() == Some(&record.session) =>
            {
                processes += 1
            }
            EventBody::CredentialIssued { session, .. } if session == &record.session => (),
            EventBody::RemoteLaunchAttributed { .. } => (),
            _ => return Err(denied()),
        }
    }
    if sessions != 1 || processes != 1 {
        return Err(denied());
    }
    Ok(true)
}

/// An agent on the source machine starts only a saved profile that remote
/// delegation admits; the caller checked the same fenced revision against the
/// destination's `[delegation].remote_allow` and the source's ceiling.
fn require_remote_child(profile: &Profile) -> StoreResult<()> {
    if profile.external
        || !profile.provider_settings.is_empty()
        || profile.permission == PermissionProfile::NamedFullBypass
    {
        return Err(fail(
            StoreErrorCode::ScopeMismatch,
            "an agent on a paired machine cannot start an external agent, one with custom provider settings, or one with full access; choose another destination agent or ask its Owner to narrow its saved profile",
        ));
    }
    Ok(())
}

/// The grant behind `stamp` is current, matches this batch's admission, and
/// holds the Owner's launch consent for `consent` in the admitted project,
/// given after the saved profile the Owner reviewed.
pub(super) fn consented(
    c: &Connection,
    batch: &AtomicBatch,
    info: &StoreInfo,
    now: i64,
    stamp: &se_types::remote::RemoteAttribution,
    consent: &se_types::remote::RemoteTarget,
) -> StoreResult<GrantRecord> {
    let grant = read::grant_for(c, batch, info, now, stamp, &consent.project)?;
    let permission = launch_permission::permission(c, &grant.grant, consent)?.ok_or_else(denied)?;
    if !permission.allowed {
        return Err(denied());
    }
    launch_permission::require_reviewed_profile(c, &grant.grant, consent)?;
    Ok(grant)
}

pub(crate) fn apply(
    c: &Connection,
    h: &EventHeader,
    record: LaunchAttribution,
    seq: i64,
) -> StoreResult<()> {
    if h.door != Door::Host
        || h.actor != Actor::Remote(record.attribution.principal.clone())
        || h.session.is_some()
        || h.scope != Scope::Project(record.target.project.clone())
    {
        return Err(denied());
    }
    let (p, a) = super::delegate::principal_key(c, &record.target.project, &record.target.agent)?;
    let session = key(record.session.as_str())?;
    let valid:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM sessions WHERE project_id=? AND agent_id=? AND session_id=?)",
        rusqlite::params![p,a,session],|r|r.get(0)).map_err(sql)?;
    if !valid {
        return Err(denied());
    }
    c.execute("INSERT INTO remote_launch_attribution(project_id,agent_id,session_id,lifecycle_id,grant_id,facts,event_seq) VALUES(?,?,?,?,?,?,?)",
        rusqlite::params![p,a,session,key(record.lifecycle.as_str())?,key(record.attribution.grant.as_str())?,encode(&record)?,seq]).map_err(sql)?;
    super::remember_source(c, &record.attribution, seq)
}

pub(crate) fn target_owned(
    c: &Connection,
    grant: &se_types::RemoteGrantId,
    target: &se_types::remote::RemoteTarget,
) -> StoreResult<bool> {
    if launch_permission::permission(c, grant, target)?.is_some_and(|p| p.allowed)
        || super::delegate::created_by_grant(c, grant, target)?
    {
        return Ok(true);
    }
    let (p, a) = super::delegate::principal_key(c, &target.project, &target.agent)?;
    c.query_row("SELECT EXISTS(SELECT 1 FROM remote_launch_attribution WHERE grant_id=? AND project_id=? AND agent_id=?)",
        rusqlite::params![key(grant.as_str())?,p,a],|r|r.get(0)).map_err(sql)
}

fn recorded_launch(
    c: &Connection,
    caller: &se_types::remote::RemoteAttribution,
    target: &se_types::remote::RemoteTarget,
    session: &se_types::SessionId,
) -> StoreResult<Option<LaunchAttribution>> {
    let Some(session_key) = crate::identity::canonical(session.as_str()) else {
        return Ok(None);
    };
    let (project, agent) = super::delegate::principal_key(c, &target.project, &target.agent)?;
    c.query_row(
        "SELECT a.facts FROM remote_launch_attribution a JOIN remote_grants g ON g.grant_id=a.grant_id WHERE g.principal_id=? AND a.project_id=? AND a.agent_id=? AND a.session_id=?",
        rusqlite::params![key(caller.principal.as_str())?, project, agent, session_key],
        |r| r.get(0),
    )
    .optional()
    .map_err(sql)?
    .map(decode::<LaunchAttribution>)
    .transpose()
    .map(|record| record.filter(|launch| launch.target == *target && launch.session == *session && launch.may_be_stopped_by(caller)))
}

pub(crate) fn validate_stop_write(
    c: &Connection,
    batch: &AtomicBatch,
    info: &StoreInfo,
    authority: &RemoteStopAuthority,
) -> StoreResult<()> {
    ready(info)?;
    let caller = &authority.caller;
    if info.schema_version < 11 {
        return Err(denied());
    }
    // Sampled here, not inherited: a stop that waited out a busy writer must be
    // judged by the clock at the moment of the decision, never the one it queued on.
    let now = crate::connection::now()?;
    read::grant_for(c, batch, info, now, caller, &authority.target.project)?;
    let record =
        recorded_launch(c, caller, &authority.target, &authority.session)?.ok_or_else(denied)?;
    super::launch_continue::require_stop_events(batch, &record)
}

impl ReadPhase {
    /// Whether this exact session was started for a remote peer, as a remote
    /// launch or a remote delegated worker. A store that predates recorded
    /// remote launches has started none.
    pub fn session_launched_remotely(
        &self,
        project: &se_types::ProjectId,
        agent: &se_types::AgentId,
        session: &se_types::SessionId,
    ) -> StoreResult<bool> {
        if self.info.schema_version < 11 {
            return Ok(false);
        }
        let Some(session) = crate::identity::canonical(session.as_str()) else {
            return Ok(false);
        };
        let (project, agent) = super::delegate::principal_key(&self.db, project, agent)?;
        self.db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM remote_launch_attribution WHERE project_id=? AND agent_id=? AND session_id=?)",
                rusqlite::params![project, agent, session],
                |r| r.get(0),
            )
            .map_err(sql)
    }
    /// Find a launch of this exact session that the current caller may stop.
    pub fn remote_launched_session(
        &self,
        caller: &se_types::remote::RemoteAttribution,
        target: &se_types::remote::RemoteTarget,
        session: &se_types::SessionId,
    ) -> StoreResult<se_types::Read<LaunchAttribution>> {
        ready(&self.info)?;
        if self.info.schema_version < 11 {
            return Ok(se_types::Read::Absent {
                checked: "this store predates recorded remote launches".into(),
            });
        }
        Ok(match recorded_launch(&self.db, caller, target, session)? {
            Some(value) => se_types::Read::Present { value },
            _ => se_types::Read::Absent {
                checked: "no launch by this caller for that exact agent and session".into(),
            },
        })
    }
}
