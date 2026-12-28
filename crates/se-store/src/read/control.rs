//! Launch/stop target metadata for self, owner, creator or active-captain
//! control. Only the target's principal, profile, live sessions and unreleased
//! processes; never its continuity, mail, turns or other private history.
use super::*;
pub(super) enum MoveHistory {
    Include,
    Skip,
}
impl SqliteSnapshot {
    pub(super) fn is_principal_retired(&self, project: &[u8], agent: &[u8]) -> StoreResult<bool> {
        if self.info.schema_version < 17 {
            return Ok(false);
        }
        self.db
            .query_row(
                "SELECT retired_seq IS NOT NULL FROM principals WHERE project_id=? AND principal_id=?",
                crate::sql_value::sql_params![project, agent],
                |r| r.get::<_, bool>(0),
            )
            .optional()
            .map_err(|error| self.read_sql(error))
            .map(|row| row.unwrap_or(false))
    }

    pub(super) fn read_active_ephemeral_agents(
        &mut self,
        after_seq: Option<u64>,
        limit: u32,
    ) -> StoreResult<(Vec<EphemeralAgentRecord>, Option<u64>)> {
        self.require_local_port()?;
        if !matches!(self.scope.visibility, Visibility::Owner) {
            return Err(fail(
                StoreErrorCode::ScopeMismatch,
                "active ephemeral agent sweep requires owner visibility",
            ));
        }
        if self.info.schema_version < 17 {
            return Ok((Vec::new(), None));
        }
        let limit = limit.clamp(1, 256);
        let after = i64::try_from(after_seq.unwrap_or(0)).map_err(invalid)?;
        let p = self.project_bytes()?;
        let scope = scope_key(&self.db, &self.scope.admission.scope, false)?;
        let idle = crate::delegation::counts_idle("p");
        let mut stmt = self
            .db
            .prepare(&format!(
                "SELECT p.first_seq, p.principal_id, p.created_by, p.ephemeral_one_shot, p.ephemeral_ttl_seconds, {idle},
                 CASE WHEN NOT {idle} THEN e.recorded_at_us
                  WHEN EXISTS(SELECT 1 FROM sessions s WHERE s.project_id=p.project_id AND s.agent_id=p.principal_id AND s.state IN ('prepared','active')) THEN NULL
                  ELSE MAX(e.recorded_at_us, COALESCE((SELECT MAX(ended.recorded_at_us) FROM sessions s JOIN events ended ON ended.seq=s.last_seq WHERE s.project_id=p.project_id AND s.agent_id=p.principal_id),0)) END,
                 (SELECT s.session_id FROM sessions s WHERE s.project_id=p.project_id AND s.agent_id=p.principal_id ORDER BY s.first_seq DESC LIMIT 1)
                 FROM principals p
                 JOIN events e ON e.seq=p.first_seq
                 WHERE p.project_id=? AND p.principal_kind='agent' AND p.retired_seq IS NULL
                   AND (p.ephemeral_one_shot=1 OR p.ephemeral_ttl_seconds IS NOT NULL)
                   AND p.first_seq>?
                 ORDER BY p.first_seq ASC LIMIT ?",
            ))
            .map_err(|error| self.read_sql(error))?;
        let fetch = i64::from(limit) + 1;
        let rows = stmt
            .query_map(crate::sql_value::sql_params![p, after, fetch], |r| {
                Ok((
                    crate::sql_value::value::<i64>(r, 0)?,
                    crate::sql_value::value::<Vec<u8>>(r, 1)?,
                    r.get::<_, Option<Vec<u8>>>(2)?,
                    crate::sql_value::value::<i64>(r, 3)?,
                    r.get::<_, Option<i64>>(4)?,
                    r.get::<_, bool>(5)?,
                    r.get::<_, Option<i64>>(6)?,
                    r.get::<_, Option<Vec<u8>>>(7)?,
                ))
            })
            .map_err(|error| self.read_sql(error))?;
        let mut out = Vec::new();
        let mut last_seq = None;
        let mut has_more = false;
        for row in rows {
            let (
                first_seq,
                agent_bytes,
                created_bytes,
                one_shot,
                ttl,
                idle_ttl,
                lifetime_from_us,
                session_bytes,
            ) = row.map_err(|error| self.read_sql(error))?;
            if out.len() == limit as usize {
                has_more = true;
                break;
            }
            let Actor::Agent(agent) = actor(&self.db, &agent_bytes, &scope)? else {
                continue;
            };
            let created_by = created_bytes
                .map(|bytes| actor(&self.db, &bytes, &scope))
                .transpose()?;
            let latest_session = session_bytes
                .map(|bytes| {
                    wire(&self.db, "session", &bytes, &scope)
                        .and_then(|value| value.try_into().map_err(invalid))
                })
                .transpose()?;
            let ttl_seconds = ttl.map(|v| u32::try_from(v).map_err(invalid)).transpose()?;
            out.push(EphemeralAgentRecord {
                agent,
                created_by,
                one_shot: one_shot != 0,
                ttl_seconds,
                idle_ttl,
                lifetime_from_us,
                latest_session,
            });
            last_seq = Some(u64::try_from(first_seq).map_err(invalid)?);
        }
        Ok((out, if has_more { last_seq } else { None }))
    }

    pub(super) fn read_control_session(
        &self,
        target: AgentId,
        session: SessionId,
    ) -> StoreResult<Read<ProjectionRecord>> {
        // Use the same native/remote grant and creator checks as ordinary
        // launch selection before reading any requested historical session.
        if let Some(refused) = self.uncontrolled(&target)? {
            return Ok(refused);
        }
        let project = self.project_bytes()?;
        let scope = scope_key(&self.db, &self.scope.admission.scope, false)?;
        let agent = key(&self.db, "agent", target.as_str(), &scope, false)?;
        let session = key(&self.db, "session", session.as_str(), &scope, false)?;
        self.head_with(
            "sessions",
            "project_id=? AND agent_id=? AND session_id=?",
            &[&project, &agent, &session],
            Some("first_seq"),
            &|seq| self.control_event(seq, &target, StoreErrorCode::Corrupt),
        )
    }
    /// The control target's non-present read, or `None` once this caller may
    /// control `target` (the grant and creator checks of launch selection).
    fn uncontrolled(&self, target: &AgentId) -> StoreResult<Option<Read<ProjectionRecord>>> {
        Ok(
            match self.read_control_target(target.clone(), MoveHistory::Skip)? {
                Read::Present { .. } => None,
                Read::Absent { checked } => Some(Read::Absent { checked }),
                Read::Unknown { what } => Some(Read::Unknown { what }),
                Read::Unreadable {
                    source,
                    reason,
                    error,
                } => Some(Read::Unreadable {
                    source,
                    reason,
                    error,
                }),
            },
        )
    }
    /// `target`'s exact process checkpoint, admitted like [`Self::read_control_session`].
    pub(super) fn read_control_process(
        &self,
        target: AgentId,
        lifecycle: LifecycleId,
    ) -> StoreResult<Read<ProjectionRecord>> {
        if let Some(refused) = self.uncontrolled(&target)? {
            return Ok(refused);
        }
        let project = self.project_bytes()?;
        let scope = scope_key(&self.db, &self.scope.admission.scope, false)?;
        let process = key(&self.db, "lifecycle", lifecycle.as_str(), &scope, false)?;
        self.head_with(
            "processes",
            "project_id=? AND process_id=?",
            &[&project, &process],
            Some("first_seq"),
            // The caller selected this lifecycle by ID. A different
            // agent's process is outside its grant.
            &|seq| self.control_event(seq, &target, StoreErrorCode::ScopeMismatch),
        )
    }
    /// Refuse unless this caller may reopen `target`'s saved conversation:
    /// the Owner, the agent itself, or the active project captain for a
    /// saved, unretired agent. A create grant never does. Only the captain's
    /// case widens this snapshot, to that one agent's capture facts; the
    /// Owner, the agent itself and the remote launch port already see what
    /// they may.
    pub(super) fn admit_resume_target(&mut self, target: AgentId) -> StoreResult<()> {
        let actor = match &self.scope.visibility {
            Visibility::SelfOnly(actor) | Visibility::SharedProject(actor) => actor,
            Visibility::Owner => return Ok(()),
            // The closed remote launch port reads under its own grant.
            Visibility::None if self.remote_launch_grant.is_some() => return Ok(()),
            Visibility::None | Visibility::Guest | Visibility::Chief(_) => {
                return Err(fail(
                    StoreErrorCode::ScopeMismatch,
                    "no local resume authority",
                ));
            }
        };
        if *actor == target {
            return Ok(());
        }
        let p = self.project_bytes()?;
        let scope = scope_key(&self.db, &self.scope.admission.scope, false)?;
        let a = key(&self.db, "agent", target.as_str(), &scope, false)?;
        crate::creator::require(&self.db, &p, &scope, actor, &a, Control::Resume)?;
        self.resume_target = Some(target);
        Ok(())
    }
    /// A capture fact or captured turn of the agent this snapshot was admitted
    /// to resume; never its mail, notes or other private history.
    pub(super) fn resume_fact(&self, body: &EventBody<StoredText>) -> StoreResult<bool> {
        let Some(target) = &self.resume_target else {
            return Ok(false);
        };
        Ok(match body {
            EventBody::CaptureSource { session, .. }
            | EventBody::CaptureFailed { session, .. }
            | EventBody::CaptureVerified { session, .. }
            | EventBody::CaptureSuppressed { session, .. } => self.session_of(session, target)?,
            EventBody::CaptureProgress { source, .. } => self.source_of(source, target)?,
            EventBody::SessionTurn { agent, .. } => agent == target,
            _ => false,
        })
    }
    pub(super) fn read_control_target(
        &self,
        target: AgentId,
        move_history: MoveHistory,
    ) -> StoreResult<Read<LaunchControlTarget>> {
        if self.remote_launch_grant.is_some() {
            self.require_remote_target(&target)?;
        }
        let p = self.project_bytes()?;
        let scope = scope_key(&self.db, &self.scope.admission.scope, false)?;
        let a = key(&self.db, "agent", target.as_str(), &scope, false)?;
        // These heads were selected by target. A foreign fact means the
        // projection is inconsistent, independent of the caller's grant.
        let load = |seq| self.control_event(seq, &target, StoreErrorCode::Corrupt);
        let principal = match self.head_with(
            "principals",
            "project_id=? AND principal_id=? AND principal_kind='agent'",
            &[&p, &a],
            Some("first_seq"),
            &load,
        )? {
            Read::Present { value } => value,
            _ => return Ok(self.absent("control target agent")),
        };
        match &self.scope.visibility {
            Visibility::None if self.remote_launch_grant.is_some() => (),
            Visibility::None | Visibility::Guest | Visibility::Chief(_) => {
                return Err(fail(
                    StoreErrorCode::ScopeMismatch,
                    "no local control authority",
                ));
            }
            Visibility::Owner => {}
            Visibility::SelfOnly(actor) | Visibility::SharedProject(actor) if *actor == target => {}
            Visibility::SelfOnly(creator) | Visibility::SharedProject(creator) => {
                crate::creator::require(&self.db, &p, &scope, creator, &a, Control::Lifecycle)?
            }
        }
        let moved_from_roots = match move_history {
            MoveHistory::Include => self.moved_from_roots(&p)?,
            MoveHistory::Skip => Vec::new(),
        };
        let profile = self.profile_head(&p, &a, &target, &load)?;
        let sessions = self.control_heads(
            "SELECT revision,last_seq,first_seq FROM sessions WHERE project_id=? AND agent_id=? AND state IN ('prepared','active') ORDER BY first_seq",
            &p,
            &a,
            &load,
        )?;
        let processes = self.control_heads(
            "SELECT h.revision,h.last_seq,h.first_seq FROM processes h INDEXED BY processes_live JOIN process_data d ON d.event_seq=h.last_seq WHERE h.project_id=? AND d.principal_id=? AND h.ownership_released=0 AND h.state NOT IN ('exited','historical') ORDER BY h.first_seq",
            &p,
            &a,
            &load,
        )?;
        // The newest session and process in any state, so stop/status/resume
        // can tell a witnessed exit from a human-released StopUnproved.
        let latest_session = self.head_with(
            "sessions",
            "project_id=? AND agent_id=? AND first_seq=(SELECT MAX(first_seq) FROM sessions WHERE project_id=? AND agent_id=?)",
            &[&p, &a, &p, &a],
            Some("first_seq"),
            &load,
        )?;
        // The newest session a launch may auto-resume: the same selector as
        // latest_session except a revoked preparation that never activated
        // never shadows an older resumable session. The activation probe
        // reads session_data, which records the lifecycle subject itself:
        // production commits SessionActivated under the caller's admission
        // (none for the owner door, the parent session for an agent), so
        // events.session_id does not identify the activated session.
        // session_data carries no project column and canonical ids are
        // scope-independent, so the probe joins the witness event by its
        // primary key and binds the event's project: another project's
        // activation of the same canonical (agent, session) can fall inside
        // this project's event range, but is never this project's witness.
        // No INDEXED BY hint: MIN_SCHEMA is 1 and session_data_agent_seq
        // only exists from schema 007, so older schemas fall back to the
        // event_seq primary key on their own; the witness join always seeks
        // events through indexed columns — zero scans on every schema.
        let resume_session = self.head_with(
            "sessions",
            "project_id=? AND agent_id=? AND first_seq=(SELECT MAX(s2.first_seq) FROM sessions s2 WHERE s2.project_id=? AND s2.agent_id=? AND (s2.state != 'revoked' OR EXISTS (SELECT 1 FROM session_data sd JOIN events e ON e.seq = sd.event_seq WHERE sd.agent_id = s2.agent_id AND sd.event_seq >= s2.first_seq AND sd.event_seq <= s2.last_seq AND sd.session_id = s2.session_id AND sd.state = 'active' AND e.project_id = s2.project_id)))",
            &[&p, &a, &p, &a],
            Some("first_seq"),
            &load,
        )?;
        let latest_process = self.head_with(
            "processes INDEXED BY processes_order",
            "project_id=? AND first_seq=(SELECT MAX(d.event_seq) FROM process_data d CROSS JOIN processes h ON h.first_seq=d.event_seq AND h.project_id=? WHERE d.principal_id=?)",
            &[&p, &p, &a],
            Some("first_seq"),
            &load,
        )?;
        let retired = self.is_principal_retired(&p, &a)?;
        Ok(Read::Present {
            value: LaunchControlTarget {
                control: ControlTarget {
                    principal,
                    profile,
                    sessions,
                    processes,
                    latest_session,
                    resume_session,
                    latest_process,
                    retired,
                },
                moved_from_roots,
            },
        })
    }
    /// Every registered root this project moved away from, newest move
    /// first. A resumed provider transcript stays under the slug of the
    /// root where it was written, so the launch plan probes these roots
    /// before the current location.
    fn moved_from_roots(&self, p: &[u8]) -> StoreResult<Vec<se_types::NativePath>> {
        use crate::apply::project::{MOVE_HISTORY_LIMIT, MOVE_HISTORY_SQL};
        let mut statement = self
            .db
            .prepare(&format!("{MOVE_HISTORY_SQL} LIMIT ?2"))
            .map_err(|e| self.read_sql(e))?;
        let mut rows = statement
            .query(rusqlite::params![p, MOVE_HISTORY_LIMIT + 1])
            .map_err(|e| self.read_sql(e))?;
        let mut roots = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for index in 0..=MOVE_HISTORY_LIMIT {
            let Some(row) = rows.next().map_err(|e| self.read_sql(e))? else {
                break;
            };
            if index == MOVE_HISTORY_LIMIT {
                return Err(fail(
                    StoreErrorCode::ReadBudgetTooSmall,
                    "legacy project move history exceeds the launch root budget; launch from a separate registration",
                ));
            }
            let seq = row.get(0).map_err(|e| self.read_sql(e))?;
            let event = load_event(&self.db, seq, &self.info)
                .map_err(|error| context(error, &self.path, StoreIoStage::ReadSnapshot))?;
            if event.header.scope != self.scope.admission.scope {
                return Err(fail(
                    StoreErrorCode::ScopeMismatch,
                    "move history reached a fact outside the admitted project",
                ));
            }
            let EventBody::ProjectMoved { from, .. } = &event.body else {
                return Err(fail(
                    StoreErrorCode::Corrupt,
                    "move history row decodes to a different event kind",
                ));
            };
            for root in from {
                if seen.insert(root.path.clone()) {
                    roots.push(root.path.clone());
                }
            }
        }
        Ok(roots)
    }
    fn control_heads(
        &self,
        sql: &str,
        p: &[u8],
        a: &[u8],
        load: &dyn Fn(i64) -> StoreResult<StoredEvent>,
    ) -> StoreResult<Vec<ProjectionRecord>> {
        let mut statement = self.db.prepare(sql).map_err(|e| self.read_sql(e))?;
        let rows = statement
            .query_map(rusqlite::params![p, a], |r| {
                Ok((
                    crate::sql_value::value::<u64>(r, 0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(|e| self.read_sql(e))?;
        rows.map(|row| {
            let (revision, seq, first) = row.map_err(|e| self.read_sql(e))?;
            Ok(ProjectionRecord {
                revision: codec::revision(revision)?,
                current: load(seq)?,
                original: (first != seq)
                    .then(|| load(first).map(Box::new))
                    .transpose()?,
            })
        })
        .collect()
    }
    /// Only the target's own metadata, session and process facts load here;
    /// every other kind, including runtime ownership facts, refuses.
    fn control_event(
        &self,
        seq: i64,
        target: &AgentId,
        mismatch: StoreErrorCode,
    ) -> StoreResult<StoredEvent> {
        let e = load_event(&self.db, seq, &self.info)
            .map_err(|error| context(error, &self.path, StoreIoStage::ReadSnapshot))?;
        let about_target = e.header.scope == self.scope.admission.scope
            && match &e.body {
                EventBody::PrincipalRenamed { principal, .. }
                | EventBody::PrincipalRoleUpdated { principal, .. } => {
                    *principal == Actor::Agent(target.clone())
                }
                EventBody::ProfileSaved { agent, .. } => agent == target,
                body => self.agent_fact(body, target)?.unwrap_or(false),
            };
        if !about_target {
            return Err(fail(
                mismatch,
                "control target read reached a fact outside the target's metadata",
            ));
        }
        Ok(e)
    }
    pub(super) fn session_of(&self, session: &SessionId, target: &AgentId) -> StoreResult<bool> {
        let p = self.project_bytes()?;
        let scope = scope_key(&self.db, &self.scope.admission.scope, false)?;
        let id = key(&self.db, "session", session.as_str(), &scope, false)?;
        let a = key(&self.db, "agent", target.as_str(), &scope, false)?;
        self.db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sessions WHERE project_id=? AND session_id=? AND agent_id=?)",
                rusqlite::params![p, id, a],
                |r| r.get(0),
            )
            .map_err(|error| self.read_sql(error))
    }
    /// Whether capture `source` belongs to a session of `target`.
    pub(super) fn source_of(&self, source: &RecordId, target: &AgentId) -> StoreResult<bool> {
        let p = self.project_bytes()?;
        let scope = scope_key(&self.db, &self.scope.admission.scope, false)?;
        let a = key(&self.db, "agent", target.as_str(), &scope, false)?;
        self.db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM capture_sources c JOIN sessions s ON s.project_id=c.project_id AND s.session_id=c.session_id WHERE c.project_id=? AND c.source_id=? AND s.agent_id=?)",
                rusqlite::params![p, source.as_bytes().as_slice(), a],
                |r| r.get(0),
            )
            .map_err(|error| self.read_sql(error))
    }
}
