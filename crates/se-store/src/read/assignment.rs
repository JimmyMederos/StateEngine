//! The active project captain, and assignment visibility, which follows its
//! assignee and that captain.
use super::*;

impl SqliteSnapshot {
    pub(super) fn read_assignments(
        &mut self,
        status: crate::assignment::AssignmentListFilter,
        assignee: Option<&AgentId>,
        budget: ReadBudget,
    ) -> StoreResult<Page<ProjectionRecord>> {
        use crate::assignment::AssignmentListFilter as Filter;
        self.require_local_port()?;
        if self.info.schema_version < 16 {
            return Err(fail(
                StoreErrorCode::MigrationFailed,
                "Assignments need a store upgrade; run se up for this data home, then retry.",
            ));
        }
        let p = self.project_bytes()?;
        let state_clause = match status {
            Filter::Open => " AND state IN ('open','working','blocked')",
            Filter::Closed => " AND state IN ('done','handed_back')",
            Filter::All => "",
        };
        let own = self.self_agent();
        if assignee.is_none()
            && !matches!(status, Filter::Open)
            && let Some(agent) = own
        {
            return self.read_self_assignments(p, state_clause, status, &agent, budget);
        }
        let mut filter = format!("project_id=?{state_clause}");
        let mut keys = vec![rusqlite::types::Value::Blob(p)];
        let assignee = match (assignee, own.as_ref()) {
            (None, Some(agent)) if !self.is_assignment_captain(agent)? => Some(agent),
            (assignee, _) => assignee,
        };
        if let Some(agent) = assignee {
            keys.push(rusqlite::types::Value::Blob(self.agent_bytes(agent)?));
            filter.push_str(" AND assignee_id=?");
        }
        self.list_heads("assignments", "opened_seq", &filter, keys, budget)
    }

    fn read_self_assignments(
        &mut self,
        project: Vec<u8>,
        state_clause: &str,
        status: crate::assignment::AssignmentListFilter,
        agent: &AgentId,
        budget: ReadBudget,
    ) -> StoreResult<Page<ProjectionRecord>> {
        const CHUNK: i64 = 64;
        let deadline = query::deadline(&budget)?;
        let agent_key = self.agent_bytes(agent)?;
        let binding = format!(
            "live:assignments:self:{status:?}:{}:{agent_key:?}",
            codec::encode(&self.scope.admission.scope)?
        );
        let (h, after) = self.window(&budget, &binding, true)?;
        let sql = format!(
            "SELECT revision,last_seq,opened_seq FROM assignments WHERE project_id=?{state_clause} AND opened_seq>? ORDER BY opened_seq LIMIT ?"
        );
        let (mut items, mut bytes, mut last, mut cursor, mut stop) =
            (Vec::new(), 0u64, after, after, StopReason::Exhausted);
        'scan: loop {
            let params = vec![
                rusqlite::types::Value::Blob(project.clone()),
                rusqlite::types::Value::Integer(i64::try_from(cursor).map_err(invalid)?),
                rusqlite::types::Value::Integer(CHUNK),
            ];
            let rows = self.query_seqs_before(&sql, params, deadline)?;
            let count = rows.len();
            if count == 0 {
                break;
            }
            for (revision, seq, sort) in rows {
                query::check_deadline(deadline)?;
                cursor = sort;
                let (row_assignee, state): (Vec<u8>, String) = self
                    .db
                    .query_row(
                        "SELECT assignee_id,state FROM assignments WHERE project_id=? AND opened_seq=?",
                        crate::sql_value::sql_params![project, sort as i64],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .map_err(|error| self.read_sql(error))?;
                if row_assignee != agent_key && !self.captain_may_inspect(agent, &state, seq)? {
                    continue;
                }
                if items.len() == budget.page.limit.get() as usize {
                    stop = StopReason::ItemLimit;
                    break 'scan;
                }
                let current = self.record(seq)?;
                let original = (sort != seq as u64)
                    .then(|| self.record(sort as i64).map(Box::new))
                    .transpose()?;
                let cost = query::event_size(&current)?
                    + original
                        .as_ref()
                        .map(|e| query::event_size(e))
                        .transpose()?
                        .unwrap_or(0);
                if bytes + cost > u64::from(budget.page.max_bytes.get()) {
                    if items.is_empty() {
                        return Err(query::budget_failure(
                            &budget,
                            cost,
                            "first head exceeds page bytes",
                        ));
                    }
                    stop = StopReason::ByteLimit;
                    break 'scan;
                }
                bytes += cost;
                last = sort;
                items.push(ProjectionRecord {
                    revision: codec::revision(revision)?,
                    original,
                    current,
                });
            }
            if (count as i64) < CHUNK {
                break;
            }
        }
        self.page(
            items,
            &budget,
            &binding,
            page::PageFacts {
                h,
                after,
                last,
                bytes,
                stop,
                remaining: None,
            },
        )
    }

    pub(super) fn read_active_captain(&mut self) -> StoreResult<Read<Option<Actor>>> {
        // The designation read keeps its own visibility and upgrade checks.
        Ok(match self.project_captain()? {
            Read::Present { .. } => {
                let p = self.project_bytes()?;
                let scope = scope_key(&self.db, &self.scope.admission.scope, false)?;
                Read::Present {
                    value: crate::captain::active(&self.db, &p, &scope)?,
                }
            }
            Read::Absent { .. } => Read::Present { value: None },
            other => other.map(|_| None),
        })
    }

    pub(super) fn is_assignment_captain(&self, agent: &AgentId) -> StoreResult<bool> {
        if let Some(captain) = self.assignment_captain.get() {
            return Ok(captain.as_ref() == Some(&Actor::Agent(agent.clone())));
        }
        let project = self.project_bytes()?;
        let scope = scope_key(&self.db, &self.scope.admission.scope, false)?;
        let captain = crate::captain::active(&self.db, &project, &scope)?;
        let matches = captain.as_ref() == Some(&Actor::Agent(agent.clone()));
        let _ = self.assignment_captain.set(captain);
        Ok(matches)
    }

    fn captain_may_inspect(
        &self,
        agent: &AgentId,
        state: &str,
        last_seq: i64,
    ) -> StoreResult<bool> {
        if matches!(state, "open" | "working" | "blocked") {
            return self.is_assignment_captain(agent);
        }
        let recorded: Option<Actor> = codec::field(&codec::facts(&self.db, last_seq)?, "captain")?;
        Ok(recorded.as_ref() == Some(&Actor::Agent(agent.clone())))
    }

    pub(super) fn assignment_visible(&self, id: &EventId, agent: &AgentId) -> StoreResult<bool> {
        let project = self.project_bytes()?;
        let scope = scope_key(&self.db, &self.scope.admission.scope, false)?;
        let id = key(&self.db, "event", id.as_str(), &scope, false)?;
        let agent_key = key(&self.db, "agent", agent.as_str(), &scope, false)?;
        let row: Option<(Vec<u8>, String, i64)> = self
            .db
            .query_row(
                "SELECT assignee_id,state,last_seq FROM assignments WHERE project_id=? AND assignment_id=?",
                crate::sql_value::sql_params![project, id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|error| self.read_sql(error))?;
        let Some((assignee, state, last_seq)) = row else {
            return Ok(false);
        };
        Ok(assignee == agent_key || self.captain_may_inspect(agent, &state, last_seq)?)
    }

    fn has_assignment_floor(&self) -> StoreResult<bool> {
        if let Some(value) = self.assignment_floor_exists.get() {
            return Ok(*value);
        }
        let project = self.project_bytes()?;
        let value: bool = self
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM assignment_floor_events WHERE project_id=?)",
                [project],
                |row| row.get(0),
            )
            .map_err(|error| self.read_sql(error))?;
        let _ = self.assignment_floor_exists.set(value);
        Ok(value)
    }

    pub(super) fn assignment_floor_visible(
        &self,
        event: &EventId,
        agent: &AgentId,
    ) -> StoreResult<bool> {
        if self.info.schema_version < 16 || !self.has_assignment_floor()? {
            return Ok(false);
        }
        let project = self.project_bytes()?;
        let scope = scope_key(&self.db, &self.scope.admission.scope, false)?;
        let event = key(&self.db, "event", event.as_str(), &scope, false)?;
        let row: Option<(String, i64)> = self.db.query_row(
            "SELECT a.state,a.last_seq FROM assignment_floor_events f JOIN assignments a ON a.project_id=f.project_id AND a.assignment_id=f.assignment_id WHERE f.project_id=? AND f.floor_event_id=?",
            crate::sql_value::sql_params![project,event], |row| Ok((row.get(0)?,row.get(1)?)),
        ).optional().map_err(|error| self.read_sql(error))?;
        match row {
            Some((state, last_seq)) => self.captain_may_inspect(agent, &state, last_seq),
            None => Ok(false),
        }
    }
}
