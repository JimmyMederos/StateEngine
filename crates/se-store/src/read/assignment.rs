//! The active project captain, and assignment visibility, which follows its
//! assignee and that captain.
use super::*;

impl SqliteSnapshot {
    pub(super) fn read_open_assignments(
        &mut self,
        assignee: Option<&AgentId>,
        budget: ReadBudget,
    ) -> StoreResult<Page<ProjectionRecord>> {
        self.require_local_port()?;
        if self.info.schema_version < 16 {
            return Err(fail(
                StoreErrorCode::MigrationFailed,
                "Assignments need a store upgrade; run se up for this data home, then retry.",
            ));
        }
        let p = self.project_bytes()?;
        let mut filter = "project_id=? AND state IN ('open','working','blocked')".to_string();
        let mut keys = vec![rusqlite::types::Value::Blob(p)];
        let assignee = match (assignee, &self.scope.visibility) {
            (None, Visibility::SelfOnly(agent)) if !self.is_assignment_captain(agent)? => {
                Some(agent)
            }
            (assignee, _) => assignee,
        };
        if let Some(agent) = assignee {
            keys.push(rusqlite::types::Value::Blob(self.agent_bytes(agent)?));
            filter.push_str(" AND assignee_id=?");
        }
        self.list_heads("assignments", "opened_seq", &filter, keys, budget)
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
        let recorded: Actor = codec::field(&codec::facts(&self.db, last_seq)?, "captain")?;
        Ok(recorded == Actor::Agent(agent.clone()))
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
