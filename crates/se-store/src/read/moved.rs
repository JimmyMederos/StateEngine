//! Facts an agent export needs beyond its paged history: where a closed agent
//! went, and how many turns its whole history holds.
use super::*;

/// The first schema with published turns.
pub(crate) const PUBLISHED_TURNS_SCHEMA: u32 = 18;

/// The newest change to anything an export of `agent` carries: its identity,
/// settings, grants, note, conversations and turns.
pub(crate) fn last_change(
    c: &Connection,
    info: &StoreInfo,
    project: &[u8],
    agent: &[u8],
    scope: &[u8],
) -> rusqlite::Result<i64> {
    let published = if info.schema_version >= PUBLISHED_TURNS_SCHEMA {
        "(SELECT max(event_seq) FROM published_turns INDEXED BY published_turns_agent_seq WHERE project_id=?1 AND agent_id=?2)"
    } else {
        "0"
    };
    c.query_row(
        &format!(
            "SELECT max(
                coalesce((SELECT max(last_seq) FROM principals WHERE project_id=?1 AND principal_id=?2),0),
                coalesce((SELECT max(last_seq) FROM profiles WHERE project_id=?1 AND agent_id=?2),0),
                coalesce((SELECT max(last_seq) FROM grants WHERE scope_key=?3 AND principal_id=?2),0),
                coalesce((SELECT max(last_seq) FROM working_state WHERE project_id=?1 AND agent_id=?2),0),
                coalesce((SELECT max(last_seq) FROM sessions WHERE project_id=?1 AND agent_id=?2),0),
                coalesce((SELECT max(event_seq) FROM turn_data INDEXED BY turn_data_agent_seq WHERE project_id=?1 AND agent_id=?2),0),
                coalesce({published},0))"
        ),
        rusqlite::params![project, agent, scope],
        |row| row.get(0),
    )
}

impl SqliteSnapshot {
    /// The position of the newest change an export of `agent` carries.
    pub(super) fn read_agent_change(&self, agent: &AgentId) -> StoreResult<StorePosition> {
        let project = self.project_bytes()?;
        let scope = scope_key(&self.db, &self.scope.admission.scope, false)?;
        let key = key(&self.db, "agent", agent.as_str(), &scope, false)?;
        let seq = last_change(&self.db, &self.info, &project, &key, &scope)
            .map_err(|error| self.read_sql(error))?;
        StorePosition::new_internal(
            self.info.id.clone(),
            self.info.incarnation,
            u64::try_from(seq).map_err(invalid)?,
        )
    }

    /// An export reads everything of one agent, as only its Owner may.
    pub(super) fn require_owner_history(&self) -> StoreResult<()> {
        self.require_local_port()?;
        if matches!(self.scope.visibility, Visibility::Owner) {
            return Ok(());
        }
        Err(fail(
            StoreErrorCode::ScopeMismatch,
            "reading an agent's whole history requires owner visibility",
        ))
    }

    /// Where and when a moved agent went; `None` while it is active or when it
    /// was a temporary agent that retired.
    pub(super) fn read_agent_move(&self, agent: &AgentId) -> StoreResult<Option<AgentMove>> {
        if self.info.schema_version < 17 {
            return Ok(None);
        }
        let project = self.project_bytes()?;
        let scope = scope_key(&self.db, &self.scope.admission.scope, false)?;
        let key = key(&self.db, "agent", agent.as_str(), &scope, false)?;
        let closed: Option<i64> = self
            .db
            .query_row(
                "SELECT retired_seq FROM principals WHERE project_id=? AND principal_id=?",
                rusqlite::params![project, key],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| self.read_sql(error))?
            .flatten();
        let Some(closed) = closed else {
            return Ok(None);
        };
        let event = load_event(&self.db, closed, &self.info)?;
        Ok(match event.body {
            EventBody::AgentMoved { to, .. } => Some(AgentMove {
                to,
                event: event.header.event,
                recorded_at_us: event.recorded_at_us,
            }),
            _ => None,
        })
    }

    /// Every turn recorded for `agent`, without the provider notices that
    /// share the captured turn log.
    pub(super) fn read_turn_total(&self, agent: &AgentId) -> StoreResult<u64> {
        let project = self.project_bytes()?;
        let scope = scope_key(&self.db, &self.scope.admission.scope, false)?;
        let key = key(&self.db, "agent", agent.as_str(), &scope, false)?;
        let published = if self.info.schema_version >= PUBLISHED_TURNS_SCHEMA {
            "(SELECT count(*) FROM published_turns INDEXED BY published_turns_agent_seq WHERE project_id=?1 AND agent_id=?2)"
        } else {
            "0"
        };
        let total: i64 = self
            .db
            .query_row(
                &format!(
                    "SELECT (SELECT count(*) FROM turn_data t INDEXED BY turn_data_agent_seq WHERE t.project_id=?1 AND t.agent_id=?2 AND NOT ({})) + {published}",
                    crate::NOTICE_ROW_SQL
                ),
                rusqlite::params![project, key],
                |row| row.get(0),
            )
            .map_err(|error| self.read_sql(error))?;
        u64::try_from(total).map_err(invalid)
    }

    /// The principal a new registration under `name` would collide with.
    pub(super) fn read_name_holder(&self, name: &str) -> StoreResult<Option<Actor>> {
        let project = self.project_bytes()?;
        let scope = scope_key(&self.db, &self.scope.admission.scope, false)?;
        let holder: Option<Vec<u8>> = self
            .db
            .query_row(
                "SELECT principal_id FROM principals WHERE project_id=? AND display_name=?",
                rusqlite::params![project, name],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| self.read_sql(error))?;
        holder
            .map(|holder| actor(&self.db, &holder, &scope))
            .transpose()
    }
}
