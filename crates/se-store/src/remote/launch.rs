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
    let basis = record.basis.as_deref();
    // A delegated worker starts under its anchor's consent, never its own.
    let consent = record.delegated_from.as_ref().unwrap_or(&record.target);
    let caller = (&record.attribution, consent);
    let grant = consented(c, batch, info, now, caller, basis.map(|b| &b.review))?;
    if let Some(anchor) = &record.delegated_from {
        super::delegate::require_worker(c, info, &grant, anchor, &record.target, basis)?;
    }
    launch_permission::require_saved_target(c, &record.target)?;
    let (revision, profile) = super::delegate::saved_profile(c, info, &record.target)?;
    if record.attribution.source.is_some() {
        // A worker's own ceiling is its anchor's, which `require_worker` holds.
        require_remote_child(&profile, basis.filter(|_| record.delegated_from.is_none()))?;
    }
    if revision != record.expected_profile {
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
/// delegation admits. For its own launch, `basis` is the target's review,
/// already sealed to its current saved profile and the Owner's consent: its
/// access stays within the source's stamped ceiling in every dimension and its
/// preset within this machine's `[delegation].max_preset`, as the caller
/// checked against the same configuration with `[delegation].remote_allow`.
fn require_remote_child(profile: &Profile, basis: Option<&LaunchBasis>) -> StoreResult<()> {
    if profile.external
        || !profile.provider_settings.is_empty()
        || profile.permission == PermissionProfile::NamedFullBypass
    {
        return Err(fail(
            StoreErrorCode::ScopeMismatch,
            "an agent on a paired machine cannot start an external agent, one with custom provider settings, or one with full access; choose another destination agent or ask its Owner to narrow its saved profile",
        ));
    }
    let Some(basis) = basis else {
        return Ok(());
    };
    let child = basis.child.as_ref().ok_or_else(|| {
        fail(
            StoreErrorCode::ScopeMismatch,
            "the source machine did not state its agent's ceiling; update StateEngine on the source machine, then retry the launch with a new key",
        )
    })?;
    let review = &basis.review;
    if !child.ceiling.admits(&review.access)
        || child
            .max_preset
            .is_some_and(|max| review.access.preset > max)
    {
        return Err(fail(
            StoreErrorCode::ScopeMismatch,
            "the destination agent's sandbox, network, Git write access or preset is broader than the calling agent's or this machine's [delegation].max_preset allows; launch a narrower destination agent or ask its Owner to narrow its profile",
        ));
    }
    Ok(())
}

/// The grant behind the caller's stamp is current, matches this batch's
/// admission, and holds the Owner's launch consent for the consented agent in
/// the admitted project, covering exactly `review`.
pub(super) fn consented(
    c: &Connection,
    batch: &AtomicBatch,
    info: &StoreInfo,
    now: i64,
    (stamp, consent): (
        &se_types::remote::RemoteAttribution,
        &se_types::remote::RemoteTarget,
    ),
    review: Option<&se_types::remote::LaunchReview>,
) -> StoreResult<GrantRecord> {
    let grant = read::grant_for(c, batch, info, now, stamp, &consent.project)?;
    let permission = launch_permission::permission(c, &grant.grant, consent)?.ok_or_else(denied)?;
    if !permission.allowed {
        return Err(denied());
    }
    launch_permission::require_reviewed(c, info, &permission, review)?;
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
