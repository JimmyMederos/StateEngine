//! Exact target metadata only. No Owner/self identity is fabricated for remote reads.
use super::*;
use se_types::{Read, remote::*};
pub struct TargetFacts {
    pub target: RemoteTarget,
    pub project_name: String,
    pub principal: ProjectionRecord,
    pub profile: Read<ProjectionRecord>,
    pub session: Read<ProjectionRecord>,
    pub process: Read<ProjectionRecord>,
    pub pending: u64,
}
fn head(
    c: &Connection,
    info: &StoreInfo,
    row: Option<(i64, i64, i64)>,
) -> StoreResult<Read<ProjectionRecord>> {
    let Some((rev, seq, first)) = row else {
        return Ok(Read::Absent {
            checked: "exact granted target has no saved head".into(),
        });
    };
    Ok(Read::Present {
        value: ProjectionRecord {
            revision: crate::codec::revision(u64::try_from(rev).map_err(invalid)?)?,
            current: crate::read::load_event(c, seq, info)?,
            original: (first != seq)
                .then(|| crate::read::load_event(c, first, info).map(Box::new))
                .transpose()?,
        },
    })
}
impl ReadPhase {
    /// The grant, scope and target are rechecked on this same finite pin.
    pub fn remote_target(
        &self,
        grant_id: &RemoteGrantId,
        authority_revision: Revision,
        verb: RemoteVerb,
        target: &RemoteTarget,
        now: i64,
    ) -> StoreResult<TargetFacts> {
        ready(&self.info)?;
        let grant = grant_at(&self.db, grant_id)?.ok_or_else(denied)?;
        if grant.store != self.info.id
            || grant.state != GrantState::Active
            || grant.expires_at_us <= now
            || grant.authority_revision != authority_revision
            || !matches!(verb, RemoteVerb::List | RemoteVerb::Watch)
            || !grant.scope.allows(verb, target)
        {
            return Err(denied());
        }
        self.client_target_facts(target)
    }

    /// Native IPC has already admitted this human. Recheck the exact local
    /// generation and selected project's original owner before sharing a view.
    /// This does not create a machine session or grant remote authority.
    pub fn local_client_target(
        &self,
        admission: &crate::Admission,
        target: &RemoteTarget,
    ) -> StoreResult<TargetFacts> {
        ready(&self.info)?;
        let crate::Actor::Human(owner) = &admission.actor else {
            return Err(denied());
        };
        if admission.session.is_some()
            || matches!(&admission.scope, crate::Scope::Project(project) if project != &target.project)
            || !matches!(self.runtime_owner()?, Read::Present { value } if value.generation.get() == admission.generation)
        {
            return Err(denied());
        }
        let p = crate::identity::key(&self.db, "project", target.project.as_str(), &[0], false)?;
        let first: i64 = self
            .db
            .query_row(
                "SELECT first_seq FROM projects WHERE project_id=? AND state='active'",
                [&p],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql)?
            .ok_or_else(denied)?;
        if !matches!(crate::read::load_event(&self.db, first, &self.info)?.body,
            EventBody::ProjectRegistered { owner: original, .. } if &original == owner)
        {
            return Err(denied());
        }
        self.client_target_facts(target)
    }

    pub(super) fn client_target_facts(&self, target: &RemoteTarget) -> StoreResult<TargetFacts> {
        let p = crate::identity::key(&self.db, "project", target.project.as_str(), &[0], false)?;
        let mut namespace = vec![1];
        namespace.extend_from_slice(&p);
        let a = crate::identity::key(&self.db, "agent", target.agent.as_str(), &namespace, false)?;
        // A wildcard grant allows any target, so the coordination home and its
        // Chief of Staff are refused here, on every remote and local view.
        let home = crate::chief::not_home_at(&self.db, "p.project_id")?;
        let project_name: Option<String>=self.db.query_row(&format!("SELECT COALESCE(json_extract(v.facts,'$.name'),json_extract(f.facts,'$.name')) FROM projects p JOIN aux_data v ON v.event_seq=p.last_seq JOIN aux_data f ON f.event_seq=p.first_seq WHERE p.project_id=? AND p.state='active'{home}"),[&p],|r|r.get(0)).optional().map_err(sql)?;
        let project_name = project_name.ok_or_else(denied)?;
        let row=self.db.query_row("SELECT revision,last_seq,first_seq FROM principals WHERE project_id=? AND principal_id=? AND principal_kind='agent'",rusqlite::params![p,a],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(sql)?;
        let Read::Present { value: principal } = head(&self.db, &self.info, row)? else {
            return Err(denied());
        };
        let row: Option<(i64, i64)> = self
            .db
            .query_row(
                "SELECT revision,last_seq FROM profiles WHERE project_id=? AND agent_id=?",
                rusqlite::params![p, a],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(sql)?;
        let row = match row {
            Some((revision, last_seq)) => {
                let first_seq = if revision > 1 {
                    self.db
                        .query_row(
                            "SELECT e.seq FROM events e JOIN aux_data a ON a.event_seq=e.seq WHERE e.project_id=?1 AND e.kind='profile.saved' AND json_extract(a.facts,'$.agent')=?2 ORDER BY e.seq ASC LIMIT 1",
                            rusqlite::params![p, target.agent.as_str()],
                            |r| r.get::<_, i64>(0),
                        )
                        .optional()
                        .map_err(sql)?
                        .unwrap_or(last_seq)
                } else {
                    last_seq
                };
                Some((revision, last_seq, first_seq))
            }
            None => None,
        };
        let profile = head(&self.db, &self.info, row)?;
        let row=self.db.query_row("SELECT revision,last_seq,first_seq FROM sessions WHERE project_id=? AND agent_id=? ORDER BY first_seq DESC LIMIT 1",rusqlite::params![p,a],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(sql)?;
        let session = head(&self.db, &self.info, row)?;
        // An activated session names its exact lifecycle. A newer registration for
        // the same agent must never substitute a different process as its witness.
        let activated = match &session {
            Read::Present { value } => match &value.current.body {
                EventBody::SessionActivated {
                    process: Some(process),
                    ..
                } => Some(process),
                _ => None,
            },
            _ => None,
        };
        let process_key = activated
            .map(|id| crate::identity::key(&self.db, "lifecycle", id.as_str(), &namespace, false))
            .transpose()?;
        let row=self.db.query_row("SELECT h.revision,h.last_seq,h.first_seq FROM processes h JOIN process_data d ON d.event_seq=h.last_seq WHERE h.project_id=?1 AND d.principal_id=?2 AND (?3 IS NULL OR h.process_id=?3) ORDER BY h.first_seq DESC LIMIT 1",rusqlite::params![p,a,process_key],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(sql)?;
        let process = head(&self.db, &self.info, row)?;
        let pending: i64 = self
            .db
            .query_row(
                "SELECT unread_count FROM resume_heads WHERE project_id=? AND principal_id=?",
                rusqlite::params![p, a],
                |r| r.get(0),
            )
            .map_err(sql)?;
        Ok(TargetFacts {
            target: target.clone(),
            project_name,
            principal,
            profile,
            session,
            process,
            pending: u64::try_from(pending).map_err(invalid)?,
        })
    }
    /// Recheck the active remote grant, project scope, active repository state,
    /// and coordination-home exclusion on this same finite SQLite pin, returning
    /// the project's current registered roots for read-only Atlas execution.
    pub fn remote_atlas_project(
        &self,
        grant_id: &RemoteGrantId,
        authority_revision: Revision,
        project: &se_types::ProjectId,
        now: i64,
    ) -> StoreResult<Vec<crate::Root>> {
        ready(&self.info)?;
        let grant = grant_at(&self.db, grant_id)?.ok_or_else(denied)?;
        if grant.store != self.info.id
            || grant.state != GrantState::Active
            || grant.expires_at_us <= now
            || grant.authority_revision != authority_revision
            || !grant.scope.allows_project(RemoteVerb::List, project)
        {
            return Err(denied());
        }
        let p = crate::identity::key(&self.db, "project", project.as_str(), &[0], false)?;
        let home = crate::chief::not_home_at(&self.db, "project_id")?;
        let seq: Option<i64> = self
            .db
            .query_row(
                &format!(
                    "SELECT last_seq FROM projects WHERE project_id=? AND state='active'{home}"
                ),
                [&p],
                |r| r.get(0),
            )
            .optional()
            .map_err(sql)?;
        let seq = seq.ok_or_else(denied)?;
        let event = crate::read::load_event(&self.db, seq, &self.info)?;
        project_roots_from_body(event.body, denied)
    }

    /// Which of `targets` this grant reaches with `verb`: inside its scope, in
    /// an active project and never in the coordination home.
    pub fn remote_reachable(
        &self,
        grant_id: &RemoteGrantId,
        authority_revision: Revision,
        verb: RemoteVerb,
        targets: &[RemoteTarget],
        now: i64,
    ) -> StoreResult<Vec<RemoteTarget>> {
        ready(&self.info)?;
        let grant = grant_at(&self.db, grant_id)?.ok_or_else(denied)?;
        if grant.store != self.info.id
            || grant.state != GrantState::Active
            || grant.expires_at_us <= now
            || grant.authority_revision != authority_revision
        {
            return Err(denied());
        }
        let home = crate::chief::not_home_at(&self.db, "project_id")?;
        let active = format!("SELECT 1 FROM projects WHERE project_id=? AND state='active'{home}");
        let mut reachable = Vec::new();
        for target in targets {
            let p =
                crate::identity::key(&self.db, "project", target.project.as_str(), &[0], false)?;
            let found: Option<i64> = self
                .db
                .query_row(&active, [&p], |row| row.get(0))
                .optional()
                .map_err(sql)?;
            if found.is_some() && grant.scope.allows(verb, target) {
                reachable.push(target.clone());
            }
        }
        Ok(reachable)
    }

    pub fn remote_store_binding(&self, store: &StoreInfo, generation: u64) -> StoreResult<()> {
        ready(&self.info)?;
        if self.info.id != store.id || self.info.incarnation != store.incarnation {
            return Err(denied());
        }
        match self.runtime_owner()? {
            Read::Present { value } if value.generation.get() == generation => Ok(()),
            _ => Err(denied()),
        }
    }
}

impl ReadPhase {
    /// Keyset discovery under current machine authority. The result is bounded
    /// by page traffic, not by the number of registered agents or projects.
    pub fn remote_list_targets(
        &self,
        grant_id: &RemoteGrantId,
        revision: Revision,
        after: Option<&RemoteTarget>,
        limit: u16,
        now: i64,
    ) -> StoreResult<Vec<RemoteTarget>> {
        let grant = grant_at(&self.db, grant_id)?.ok_or_else(denied)?;
        if grant.store != self.info.id
            || grant.state != GrantState::Active
            || grant.authority_revision != revision
            || grant.expires_at_us <= now
            || !grant.scope.verbs.contains(&RemoteVerb::List)
            || !(1..=101).contains(&limit)
        {
            return Err(denied());
        }
        if !grant.scope.targets.is_empty() {
            let mut targets = grant.scope.targets;
            targets.sort();
            return Ok(targets
                .into_iter()
                .filter(|t| after.is_none_or(|a| t > a))
                .take(usize::from(limit))
                .collect());
        }
        let (p, a) = match after {
            Some(target) => {
                let p = crate::identity::key(
                    &self.db,
                    "project",
                    target.project.as_str(),
                    &[0],
                    false,
                )?;
                let mut namespace = vec![1];
                namespace.extend_from_slice(&p);
                let a = crate::identity::key(
                    &self.db,
                    "agent",
                    target.agent.as_str(),
                    &namespace,
                    false,
                )?;
                (Some(p), Some(a))
            }
            None => (None, None),
        };
        // Remote listings never include the coordination home's agents.
        let home = crate::chief::not_home_at(&self.db, "p.project_id")?;
        let mut query = self.db.prepare(&format!("SELECT a.project_id,a.principal_id FROM principals a JOIN projects p USING(project_id) WHERE a.principal_kind='agent' AND p.state='active'{home} AND (?1 IS NULL OR a.project_id>?1 OR (a.project_id=?1 AND a.principal_id>?2)) ORDER BY a.project_id,a.principal_id LIMIT ?3")).map_err(sql)?;
        let rows = query
            .query_map(rusqlite::params![p, a, i64::from(limit)], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
            })
            .map_err(sql)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sql)?;
        rows.into_iter()
            .map(|(p, a)| {
                let project = crate::identity::project_from_key(&self.db, &p)?;
                let mut namespace = vec![1];
                namespace.extend_from_slice(&p);
                let wire = crate::identity::wire(&self.db, "agent", &a, &namespace)?;
                let agent = crate::identity::decode_agent(&self.db, wire, &namespace)?;
                Ok(RemoteTarget { project, agent })
            })
            .collect()
    }
}

fn project_roots_from_body(
    body: EventBody<StoredText>,
    denied: impl FnOnce() -> Box<StoreError>,
) -> StoreResult<Vec<crate::Root>> {
    match body {
        EventBody::ProjectRegistered { roots, .. } | EventBody::ProjectUpdated { roots, .. } => {
            Ok(roots)
        }
        EventBody::ProjectMoved { to, .. } => Ok(vec![to]),
        EventBody::ProjectRemoved { .. }
        | EventBody::CoordinationHomeCreated { .. }
        | EventBody::ChiefDesignated { .. }
        | EventBody::ProjectAttached { .. }
        | EventBody::ProjectAttachmentRevoked { .. }
        | EventBody::ChiefDirectiveRouted { .. }
        | EventBody::ProjectCaptainChanged { .. }
        | EventBody::CaptainMessageRouted { .. }
        | EventBody::AssignmentOpened { .. }
        | EventBody::AssignmentTransitioned { .. }
        | EventBody::ChannelRecorded { .. }
        | EventBody::RemoteSecurity { .. }
        | EventBody::RemoteMessageAttributed { .. }
        | EventBody::RemoteLaunchAttributed { .. }
        | EventBody::RemoteDelegateAttributed { .. }
        | EventBody::RemoteMailboxRecorded { .. }
        | EventBody::PrincipalRegistered { .. }
        | EventBody::PrincipalRenamed { .. }
        | EventBody::PrincipalRoleUpdated { .. }
        | EventBody::AgentRetired { .. }
        | EventBody::AliasImported { .. }
        | EventBody::ProfileSaved { .. }
        | EventBody::GrantRecorded { .. }
        | EventBody::SessionPrepared { .. }
        | EventBody::SessionActivated { .. }
        | EventBody::SessionEnded { .. }
        | EventBody::SessionRevoked { .. }
        | EventBody::CredentialIssued { .. }
        | EventBody::CredentialActivated { .. }
        | EventBody::CredentialRotated { .. }
        | EventBody::CredentialRevoked { .. }
        | EventBody::MessageSent { .. }
        | EventBody::WorkMessageSent { .. }
        | EventBody::MessageDelivered { .. }
        | EventBody::MessageRead { .. }
        | EventBody::MessageDismissed { .. }
        | EventBody::MessageSuperseded { .. }
        | EventBody::DecisionProposed { .. }
        | EventBody::DecisionRatified { .. }
        | EventBody::DecisionRejected { .. }
        | EventBody::DecisionRetracted { .. }
        | EventBody::DecisionSuperseded { .. }
        | EventBody::SessionTurn { .. }
        | EventBody::SessionTurnPublished { .. }
        | EventBody::CaptureSource { .. }
        | EventBody::CaptureProgress { .. }
        | EventBody::CaptureVerified { .. }
        | EventBody::CaptureFailed { .. }
        | EventBody::CaptureSuppressed { .. }
        | EventBody::ProcessRegistered { .. }
        | EventBody::ProcessTransition { .. }
        | EventBody::WorkingStateSet { .. }
        | EventBody::CursorRecorded { .. }
        | EventBody::CursorAcknowledged { .. }
        | EventBody::EffectRequested { .. }
        | EventBody::EffectOffered { .. }
        | EventBody::EffectSettled { .. }
        | EventBody::IntegrationRecorded { .. }
        | EventBody::RuntimeOwnerEstablished { .. }
        | EventBody::RuntimeHandoverRecorded { .. }
        | EventBody::BackupRecorded { .. }
        | EventBody::ImportStarted { .. }
        | EventBody::ImportProgress { .. }
        | EventBody::ImportFinished { .. }
        | EventBody::ImportUnreadable { .. }
        | EventBody::LegacyRetained { .. }
        | EventBody::TurnErased { .. }
        | EventBody::MessageErased { .. }
        | EventBody::ErasureRequested { .. }
        | EventBody::ErasureCompleted { .. }
        | EventBody::RecoveryRecorded { .. } => Err(denied()),
    }
}
