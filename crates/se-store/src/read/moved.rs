//! Facts an agent export needs beyond its paged history: where a closed agent
//! went, and how many turns its whole history holds.
use super::*;

/// The first schema with published turns.
const PUBLISHED_TURNS_SCHEMA: u32 = 18;

/// The first schema whose readers know a moved agent and an operation as long
/// as a whole imported history.
pub const AGENT_TRANSFER_SCHEMA: u32 = 24;

/// The newest change to anything an export of `agent` carries: its identity,
/// settings, grants, note, conversations and turns, and the erasing of any
/// turn. The events that erase commit with the request that names them.
pub(crate) fn last_change(
    c: &Connection,
    info: &StoreInfo,
    project: &[u8],
    agent: &[u8],
    scope: &[u8],
) -> rusqlite::Result<i64> {
    let (published, erased_published) = if info.schema_version >= PUBLISHED_TURNS_SCHEMA {
        (
            "(SELECT max(event_seq) FROM published_turns INDEXED BY published_turns_agent_seq WHERE project_id=?1 AND agent_id=?2)",
            "EXISTS(SELECT 1 FROM published_turns p WHERE p.event_seq=f.event_seq AND p.project_id=?1 AND p.agent_id=?2)",
        )
    } else {
        ("0", "0")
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
                coalesce({published},0),
                coalesce((SELECT max(x.requested_seq) FROM erased_fields f JOIN erasures x ON x.erasure_id=f.erasure_id WHERE EXISTS(SELECT 1 FROM turn_data t WHERE t.event_seq=f.event_seq AND t.project_id=?1 AND t.agent_id=?2) OR {erased_published}),0))"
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
        if self.info.schema_version < AGENT_TRANSFER_SCHEMA {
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
        Ok(event.body.agent_moved().map(|(_, to, _)| AgentMove {
            to: to.to_owned(),
            event: event.header.event.clone(),
            recorded_at_us: event.recorded_at_us,
        }))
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
