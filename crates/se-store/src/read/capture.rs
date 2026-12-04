use super::*;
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
            Visibility::Guest | Visibility::None => false,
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
        let p = self.project_bytes()?;
        let scope = scope_key(&self.db, &self.scope.admission.scope, false)?;
        let session = key(&self.db, "session", id.as_str(), &scope, false)?;
        if let Visibility::SelfOnly(agent) = &self.scope.visibility
            && !self.session_visible(&id, agent)?
        {
            return Err(fail(
                StoreErrorCode::ScopeMismatch,
                "session belongs to another principal or is absent",
            ));
        }
        self.head(
            "sessions",
            "project_id=? AND session_id=?",
            &[&p, &session],
            Some("first_seq"),
        )
    }
    pub(super) fn read_capture_source(&self, id: RecordId) -> StoreResult<Read<ProjectionRecord>> {
        let p = self.project_bytes()?;
        let row:Option<(u64,i64,Vec<u8>)>=self.db.query_row("SELECT revision,last_seq,source_incarnation FROM capture_sources WHERE project_id=? AND source_id=?",rusqlite::params![p,id.as_bytes().as_slice()],|r|Ok((crate::sql_value::value(r,0)?,r.get(1)?,r.get(2)?))).optional().map_err(|error| self.read_sql(error))?;
        let Some((revision, last, incarnation)) = row else {
            return Ok(self.absent("capture source"));
        };
        if let Visibility::SelfOnly(agent) = &self.scope.visibility
            && !self.source_visible(&id, agent)?
            && !self.resume_admits_source(&id)?
        {
            return Err(fail(
                StoreErrorCode::ScopeMismatch,
                "capture source belongs to another principal",
            ));
        }
        let first:Option<i64>=self.db.query_row("SELECT MAX(event_seq) FROM aux_data INDEXED BY capture_source_natural WHERE json_extract(facts,'$.capture_kind')='source' AND json_extract(facts,'$.project')=? AND json_extract(facts,'$.source')=? AND json_extract(facts,'$.incarnation')=? AND event_seq<=?",rusqlite::params![project(&self.scope.admission.scope)?.as_str(),codec::encode(&id)?,codec::encode(&incarnation)?,last],|r|r.get(0)).map_err(|error| self.read_sql(error))?;
        let first = first.ok_or_else(|| {
            fail(
                StoreErrorCode::ProjectionInconsistent,
                "capture source registration fact is absent",
            )
        })?;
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
    }
    pub(super) fn read_turn(&self, id: RecordId) -> StoreResult<Read<StoredEvent>> {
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
