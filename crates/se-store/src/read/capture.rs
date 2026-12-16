use super::*;
/// The most capture sources one native file may be bound to in a single read.
const BOUND_SOURCES: usize = 4096;
impl SqliteSnapshot {
    pub(super) fn read_capture_outcome(
        &self,
        source: RecordId,
        kind: Option<EventKind>,
    ) -> StoreResult<Read<StoredEvent>> {
        let kind = match kind {
            None => None,
            Some(EventKind::CaptureFailed) => Some("capture.failed"),
            Some(EventKind::CaptureVerified) => Some("capture.verified"),
            _ => return Err(invalid("capture outcome kind")),
        };
        let record = match self.read_capture_source(source)? {
            Read::Present { value } => value,
            Read::Absent { .. } => {
                return Err(fail(
                    StoreErrorCode::ReferenceMissing,
                    "capture source is absent; no final outcome can be inferred",
                ));
            }
            _ => {
                return Err(fail(
                    StoreErrorCode::ProjectionInconsistent,
                    "capture source is unavailable",
                ));
            }
        };
        let original = record.original.as_deref().unwrap_or(&record.current);
        let EventBody::CaptureSource { session, .. } = &original.body else {
            return Err(fail(
                StoreErrorCode::ProjectionInconsistent,
                "capture source original registration is unavailable",
            ));
        };
        let scope = scope_key(&self.db, &self.scope.admission.scope, false)?;
        let id = key(&self.db, "session", session.as_str(), &scope, false)?;
        let seq: Option<i64> = self.db.query_row("SELECT seq FROM events INDEXED BY events_session_seq WHERE project_id=? AND session_id=? AND seq>? AND kind IN ('capture.failed','capture.verified') AND (? IS NULL OR kind=?) ORDER BY seq DESC LIMIT 1",crate::sql_value::sql_params![self.project_bytes()?,id,record.current.position.sequence(),kind,kind],|row|row.get(0)).optional().map_err(|error|self.read_sql(error))?;
        let Some(seq) = seq else {
            return Ok(self.absent("capture outcome after the current source cursor"));
        };
        let event = self.record(seq)?;
        if !matches!(&event.body, EventBody::CaptureFailed {source:found,session:recorded,..} | EventBody::CaptureVerified {source:found,session:recorded,..} if *found==source && recorded==session)
        {
            return Err(fail(
                StoreErrorCode::ProjectionInconsistent,
                "capture outcome differs from the exact protected source/session",
            ));
        }
        Ok(Read::Present { value: event })
    }
    pub(super) fn read_capture_failures(
        &self,
        source: RecordId,
    ) -> StoreResult<Read<Vec<StoredEvent>>> {
        let record = match self.read_capture_source(source)? {
            Read::Present { value } => value,
            Read::Absent { .. } => {
                return Err(fail(
                    StoreErrorCode::ReferenceMissing,
                    "capture source is absent; no final outcome can be inferred",
                ));
            }
            _ => {
                return Err(fail(
                    StoreErrorCode::ProjectionInconsistent,
                    "capture source is unavailable",
                ));
            }
        };
        let original = record.original.as_deref().unwrap_or(&record.current);
        let EventBody::CaptureSource { session, .. } = &original.body else {
            return Err(fail(
                StoreErrorCode::ProjectionInconsistent,
                "capture source original registration is unavailable",
            ));
        };
        let scope = scope_key(&self.db, &self.scope.admission.scope, false)?;
        let id = key(&self.db, "session", session.as_str(), &scope, false)?;
        let mut stmt = self
            .db
            .prepare(
                "SELECT seq FROM events INDEXED BY events_session_seq WHERE project_id=? AND session_id=? AND seq>? AND kind='capture.failed' ORDER BY seq DESC LIMIT 65",
            )
            .map_err(|error| self.read_sql(error))?;
        let seqs: Vec<i64> = stmt
            .query_map(
                crate::sql_value::sql_params![
                    self.project_bytes()?,
                    id,
                    record.current.position.sequence()
                ],
                |row| row.get(0),
            )
            .map_err(|error| self.read_sql(error))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|error| self.read_sql(error))?;
        if seqs.len() > 64 {
            return Ok(Read::Unknown {
                what: "more than 64 capture.failed outcomes exist after the source cursor".into(),
            });
        }
        let mut events = Vec::with_capacity(seqs.len());
        for seq in seqs {
            let event = self.record(seq)?;
            if !matches!(
                &event.body,
                EventBody::CaptureFailed {
                    source: found,
                    session: recorded,
                    ..
                } if *found == source && recorded == session
            ) {
                return Err(fail(
                    StoreErrorCode::ProjectionInconsistent,
                    "capture failure differs from the exact protected source/session",
                ));
            }
            events.push(event);
        }
        Ok(Read::Present { value: events })
    }
    pub(super) fn read_capture_source_process_exited(&self, source: RecordId) -> StoreResult<bool> {
        let record = match self.read_capture_source(source)? {
            Read::Present { value } => value,
            Read::Absent { .. } => return Ok(false),
            Read::Unreadable { reason, .. } | Read::Unknown { what: reason } => {
                return Err(crate::error::fail(StoreErrorCode::Unreadable, reason));
            }
        };
        let original = record.original.as_deref().unwrap_or(&record.current);
        let EventBody::CaptureSource { session, .. } = &original.body else {
            return Ok(false);
        };
        let scope = scope_key(&self.db, &self.scope.admission.scope, false)?;
        let id = key(&self.db, "session", session.as_str(), &scope, false)?;
        let mut stmt = self
            .db
            .prepare(
                "SELECT h.state, h.ownership_released FROM process_data d CROSS JOIN processes h ON h.project_id=? AND h.process_id=d.process_id AND h.last_seq=d.event_seq WHERE d.target_session_id=? LIMIT 65",
            )
            .map_err(|error| self.read_sql(error))?;
        let rows: Vec<(String, bool)> = stmt
            .query_map(
                crate::sql_value::sql_params![self.project_bytes()?, id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|error| self.read_sql(error))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|error| self.read_sql(error))?;
        Ok(!rows.is_empty()
            && rows.len() <= 64
            && rows
                .iter()
                .all(|(state, released)| state == "exited" && !released))
    }
    pub(super) fn session_visible(
        &self,
        session: &SessionId,
        agent: &AgentId,
    ) -> StoreResult<bool> {
        self.capture_agent_bytes(agent)?;
        self.session_of(session, agent)
    }
    pub(super) fn source_visible(&self, source: &RecordId, agent: &AgentId) -> StoreResult<bool> {
        self.capture_agent_bytes(agent)?;
        self.source_of(source, agent)
    }
    /// The key of `agent` for a capture read: a self-only reader itself, or
    /// the one agent this snapshot was admitted to resume. Any other refuses.
    pub(super) fn capture_agent_bytes(&self, agent: &AgentId) -> StoreResult<Vec<u8>> {
        if self.resume_target.as_ref() == Some(agent) {
            let scope = scope_key(&self.db, &self.scope.admission.scope, false)?;
            return key(&self.db, "agent", agent.as_str(), &scope, false);
        }
        self.agent_bytes(agent)
    }
    /// Refuse, before any capture lookup, a session this reader may not see:
    /// the Owner and shared-project readers see every session, a self-only
    /// reader its own and the agent it was admitted to resume, and no other
    /// reader any. Only ownership is read here; the session projection keeps
    /// ordinary visibility.
    pub(super) fn require_capture_session(&self, session: &SessionId) -> StoreResult<()> {
        let admitted = match &self.scope.visibility {
            Visibility::Owner | Visibility::SharedProject(_) => true,
            Visibility::SelfOnly(agent) => {
                self.session_of(session, agent)?
                    || self
                        .resume_target
                        .as_ref()
                        .map(|target| self.session_of(session, target))
                        .transpose()?
                        .unwrap_or(false)
            }
            Visibility::Guest | Visibility::None | Visibility::Chief(_) => false,
        };
        if !admitted {
            return Err(fail(
                StoreErrorCode::ScopeMismatch,
                "session belongs to another principal or is absent",
            ));
        }
        Ok(())
    }
    /// The source belongs to the agent this snapshot was admitted to resume.
    fn resume_admits_source(&self, source: &RecordId) -> StoreResult<bool> {
        match &self.resume_target {
            Some(target) => self.source_of(source, target),
            None => Ok(false),
        }
    }
    pub(super) fn read_session(&self, id: SessionId) -> StoreResult<Read<ProjectionRecord>> {
        let reader = self.point_reader("session")?;
        let p = self.project_bytes()?;
        let scope = scope_key(&self.db, &self.scope.admission.scope, false)?;
        let session = key(&self.db, "session", id.as_str(), &scope, false)?;
        if let Visibility::SelfOnly(agent) = &self.scope.visibility
            && !self.session_visible(&id, agent)?
        {
            return Err(hidden("session"));
        }
        let read = self.head(
            "sessions",
            "project_id=? AND session_id=?",
            &[&p, &session],
            Some("first_seq"),
        );
        self.settle_point(reader, "session", read)
    }
    pub(super) fn read_capture_source(&self, id: RecordId) -> StoreResult<Read<ProjectionRecord>> {
        let reader = self.point_reader("capture source")?;
        let p = self.project_bytes()?;
        let row:Option<(u64,i64,Vec<u8>)>=self.db.query_row("SELECT revision,last_seq,source_incarnation FROM capture_sources WHERE project_id=? AND source_id=?",rusqlite::params![p,id.as_bytes().as_slice()],|r|Ok((crate::sql_value::value(r,0)?,r.get(1)?,r.get(2)?))).optional().map_err(|error| self.read_sql(error))?;
        let Some((revision, last, incarnation)) = row else {
            // A source not yet recorded still names its session; only a
            // reader of that session's agent learns that it is absent.
            return match reader {
                PointReader::All => Ok(self.absent("capture source")),
                PointReader::Agents if self.reads_unrecorded_source(&id)? => {
                    Ok(self.absent("capture source"))
                }
                PointReader::Agents => Err(hidden("capture source")),
            };
        };
        if let Visibility::SelfOnly(agent) = &self.scope.visibility
            && !self.source_visible(&id, agent)?
            && !self.resume_admits_source(&id)?
        {
            return Err(hidden("capture source"));
        }
        let first:Option<i64>=self.db.query_row("SELECT MAX(event_seq) FROM aux_data INDEXED BY capture_source_natural WHERE json_extract(facts,'$.capture_kind')='source' AND json_extract(facts,'$.project')=? AND json_extract(facts,'$.source')=? AND json_extract(facts,'$.incarnation')=? AND event_seq<=?",rusqlite::params![project(&self.scope.admission.scope)?.as_str(),codec::encode(&id)?,codec::encode(&incarnation)?,last],|r|r.get(0)).map_err(|error| self.read_sql(error))?;
        let first = first.ok_or_else(|| {
            fail(
                StoreErrorCode::ProjectionInconsistent,
                "capture source registration fact is absent",
            )
        })?;
        let read = (|| {
            Ok(Read::Present {
                value: ProjectionRecord {
                    revision: codec::revision(revision)?,
                    current: self.record(last)?,
                    original: if first == last {
                        None
                    } else {
                        Some(Box::new(self.record(first)?))
                    },
                },
            })
        })();
        self.settle_point(reader, "capture source", read)
    }
    /// The lineage of `agent`'s sessions whose capture is bound to the native
    /// file `incarnation`. Only readers of that agent, an admitted resume
    /// included, get past the first check, so others learn nothing of which
    /// files exist. The preparation is read here and reduced to its lineage
    /// fields, rather than through the general readers, so an admitted
    /// resume still never receives a private preparation event. More
    /// candidate bindings than [`BOUND_SOURCES`] are refused, never truncated.
    /// Prior versions recorded logical bindings even on unchanged resumes.
    /// Exclude those before the limit so old stores can still recover lineage.
    pub(super) fn read_fork_source_candidates(
        &self,
        agent: &AgentId,
        conversation: &str,
        incarnation: &[u8],
    ) -> StoreResult<Vec<BoundSource>> {
        if !self.reads_agent(agent)? {
            return Err(hidden("capture source"));
        }
        let p = self.project_bytes()?;
        let scope = scope_key(&self.db, &self.scope.admission.scope, false)?;
        let a = match key(&self.db, "agent", agent.as_str(), &scope, false) {
            Ok(a) => a,
            Err(e) if e.code == StoreErrorCode::ReferenceMissing => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut statement = self
            .db
            .prepare_cached(
                // CROSS JOIN fixes the order: one pass over this project's
                // sources by file, then each session by its primary key.
                "SELECT s.first_seq,c.source_id FROM capture_sources c CROSS JOIN sessions s ON s.project_id=c.project_id AND s.session_id=c.session_id
                 WHERE c.project_id=? AND c.source_incarnation=? AND s.agent_id=?
                 AND NOT EXISTS (
                     SELECT 1 FROM session_data d JOIN symbols n ON n.id=d.native_ref
                     WHERE d.event_seq=s.first_seq AND d.provider='codex' AND n.value=?
                 )
                 ORDER BY s.first_seq LIMIT ?",
            )
            .map_err(|error| self.read_sql(error))?;
        let rows = statement
            .query_map(
                rusqlite::params![
                    p,
                    incarnation,
                    a,
                    conversation.as_bytes(),
                    BOUND_SOURCES as i64 + 1
                ],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)),
            )
            .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>)
            .map_err(|error| self.read_sql(error))?;
        if rows.len() > BOUND_SOURCES {
            return Err(fail(
                StoreErrorCode::ReadBudgetTooSmall,
                "more capture sources are bound to this native file than one read returns",
            ));
        }
        let inconsistent = |what| fail(StoreErrorCode::ProjectionInconsistent, what);
        rows.into_iter()
            .map(|(first, source)| {
                let prepared = load_event(&self.db, first, &self.info)
                    .map_err(|error| context(error, &self.path, StoreIoStage::ReadSnapshot))?;
                let EventBody::SessionPrepared {
                    session,
                    agent: owner,
                    provider,
                    native_ref: planned,
                    ..
                } = prepared.body
                else {
                    return Err(inconsistent(
                        "a listed session's first event is not its preparation",
                    ));
                };
                let Read::Present { value: bound } =
                    self.read_capture_source(codec::capture::record(source)?)?
                else {
                    return Err(inconsistent("a listed capture source is not readable"));
                };
                let EventBody::CaptureSource {
                    session: of,
                    native_ref,
                    ..
                } = &bound.original.as_deref().unwrap_or(&bound.current).body
                else {
                    return Err(inconsistent("a listed capture source has no binding event"));
                };
                if of != &session || &owner != agent {
                    return Err(inconsistent(
                        "a listed capture source names another session or agent",
                    ));
                }
                Ok(BoundSource {
                    session,
                    agent: owner,
                    provider,
                    planned,
                    bound: native_ref.clone(),
                })
            })
            .collect()
    }
    /// Whether an unrecorded capture source is the one a session of an agent
    /// this reader reads for derives. Sessions share the source's timestamp
    /// prefix, so only those few are checked.
    fn reads_unrecorded_source(&self, source: &RecordId) -> StoreResult<bool> {
        let bytes = source.as_bytes();
        let (mut low, mut high) = ([0u8; 16], [0xffu8; 16]);
        low[..6].copy_from_slice(&bytes[..6]);
        high[..6].copy_from_slice(&bytes[..6]);
        let p = self.project_bytes()?;
        let scope = scope_key(&self.db, &self.scope.admission.scope, false)?;
        let mut statement = self
            .db
            .prepare_cached(
                "SELECT session_id,agent_id FROM sessions WHERE project_id=? AND session_id BETWEEN ? AND ? LIMIT 65",
            )
            .map_err(|error| self.read_sql(error))?;
        let rows = statement
            .query_map(rusqlite::params![p, low, high], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
            })
            .map_err(|error| self.read_sql(error))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| self.read_sql(error))?;
        if rows.len() > 64 {
            return Err(fail(
                StoreErrorCode::ReadIncomplete,
                "more than 64 sessions share this capture source's timestamp",
            ));
        }
        for (session, agent) in rows {
            let session: SessionId = typed_wire(&self.db, "session", &session, &scope)?;
            let derived = crate::session_record_parts(&session, crate::CAPTURE_SOURCE)
                .map_err(invalid)?
                .map(|(time, random)| RecordId::from_parts(time, random))
                .transpose()?;
            if derived == Some(*source) {
                let agent: AgentId = typed_wire(&self.db, "agent", &agent, &scope)?;
                return self.reads_agent(&agent);
            }
        }
        Ok(false)
    }
    pub(super) fn read_turn(&self, id: RecordId) -> StoreResult<Read<StoredEvent>> {
        let reader = self.point_reader("turn")?;
        let read = self.read_turn_record(id);
        self.settle_point(reader, "turn", read)
    }
    fn read_turn_record(&self, id: RecordId) -> StoreResult<Read<StoredEvent>> {
        let project = self.project_bytes()?;
        let seq: Option<i64> = self
            .db
            .query_row(
                "SELECT event_seq FROM turn_data INDEXED BY turn_data_id
             WHERE project_id=? AND turn_id=?",
                rusqlite::params![project, id.as_bytes().as_slice()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| self.read_sql(error))?;
        let Some(seq) = seq else {
            return Ok(self.absent("turn"));
        };
        let event = self.record(seq)?;
        if event.header.scope != self.scope.admission.scope
            || !matches!(&event.body, EventBody::SessionTurn { turn, .. } if *turn == id)
        {
            return Err(fail(
                StoreErrorCode::ProjectionInconsistent,
                "turn index differs from its immutable event",
            ));
        }
        Ok(Read::Present { value: event })
    }
    pub(super) fn read_turns(
        &mut self,
        agent: AgentId,
        budget: ReadBudget,
    ) -> StoreResult<Page<StoredEvent>> {
        let deadline = query::deadline(&budget)?;
        let p = self.project_bytes()?;
        let a = self.agent_bytes(&agent)?;
        let binding = format!("history:turns:{}", agent.as_str());
        let (h, after) = self.window(&budget, &binding, false)?;
        let rows=self.query_seqs_before("SELECT e.entity_revision,t.event_seq,t.event_seq FROM turn_data t INDEXED BY turn_data_agent_seq JOIN events e ON e.seq=t.event_seq WHERE t.project_id=? AND t.agent_id=? AND t.event_seq>? AND t.event_seq<=? ORDER BY t.event_seq LIMIT ?",vec![rusqlite::types::Value::Blob(p),rusqlite::types::Value::Blob(a),rusqlite::types::Value::Integer(after as i64),rusqlite::types::Value::Integer(h as i64),rusqlite::types::Value::Integer(i64::from(budget.page.limit.get())+1)],deadline)?;
        self.collect_page(
            rows,
            page::PageCollect {
                budget: &budget,
                binding: &binding,
                h,
                after,
                deadline,
                oversize_cause: "first complete turn exceeds page bytes",
            },
            |(_, seq, _)| {
                let event = self.record(seq)?;
                let cost = query::event_size(&event)?;
                Ok((event, cost, seq as u64))
            },
        )
    }
}
