//! The project roster, selected in SQL so a page limit counts matching agents.
use super::*;

/// Temporary agents came with this schema; earlier stores have none, retired
/// or not.
const TEMPORARY_AGENTS_SCHEMA: u32 = 17;

impl SqliteSnapshot {
    /// People are principals of a project too, but no part of its roster.
    pub(super) fn read_agents(
        &mut self,
        selection: AgentSelection,
        budget: ReadBudget,
    ) -> StoreResult<Page<ProjectionRecord>> {
        let project = self.project_bytes()?;
        let filter = roster_filter(selection, self.info.schema_version);
        // The filter is part of the cursor's binding, so a cursor from another
        // selection is refused rather than resumed in the wrong roster.
        self.list_heads(
            "principals",
            "first_seq",
            &filter,
            vec![rusqlite::types::Value::Blob(project)],
            budget,
        )
    }
}

fn roster_filter(selection: AgentSelection, schema: u32) -> String {
    let AgentSelection {
        include_retired,
        only_temporary,
        only_active,
    } = selection;
    let has_temporary = schema >= TEMPORARY_AGENTS_SCHEMA;
    let mut filter = String::from("project_id=? AND principal_kind='agent'");
    if !include_retired && has_temporary {
        // A moved agent is a saved one: it stays listed, saying where it went.
        filter.push_str(
            " AND (retired_seq IS NULL OR EXISTS(SELECT 1 FROM events closed WHERE closed.seq=retired_seq AND closed.kind='agent.moved'))",
        );
    }
    if only_temporary {
        filter.push_str(if has_temporary {
            " AND (ephemeral_one_shot!=0 OR ephemeral_ttl_seconds IS NOT NULL)"
        } else {
            " AND 0"
        });
    }
    if only_active {
        filter.push_str(
            " AND (EXISTS(SELECT 1 FROM sessions s WHERE s.project_id=principals.project_id AND s.agent_id=principals.principal_id AND s.state='active')
              OR EXISTS(SELECT 1 FROM processes p JOIN process_data d ON d.event_seq=p.last_seq WHERE p.project_id=principals.project_id AND d.principal_id=principals.principal_id AND p.ownership_released=0 AND p.state NOT IN ('exited','historical')))",
        );
    }
    filter
}
