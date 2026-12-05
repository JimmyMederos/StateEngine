//! Targeted retained registration lookup; never enumerate the event floor.
use super::*;

impl SqliteSnapshot {
    /// One project's head. The coordination home is not a repository
    /// project, so its exact ID finds nothing, exactly as its name does,
    /// except to a reader already admitted to the home itself, such as the
    /// Chief of Staff's own launch.
    pub(super) fn project_head(&self, p: &[u8]) -> StoreResult<Read<ProjectionRecord>> {
        let admitted =
            matches!(self.scope.admission.scope, Scope::Project(_)) && self.project_bytes()? == p;
        let filter = if admitted {
            "project_id=?".to_owned()
        } else {
            crate::chief::project_filter(self.info.schema_version, "project_id=?")
        };
        self.head("projects", &filter, &[&p], Some("first_seq"))
    }
    /// Active repository projects; the coordination home is never listed.
    pub(super) fn active_projects(
        &mut self,
        budget: ReadBudget,
    ) -> StoreResult<Page<ProjectionRecord>> {
        let filter = crate::chief::project_filter(self.info.schema_version, "state='active'");
        self.list_heads("projects", "first_seq", &filter, vec![], budget)
    }
    pub(super) fn read_removed_projects(
        &mut self,
        query: RemovedProjectQuery,
        budget: ReadBudget,
    ) -> StoreResult<Page<ProjectionRecord>> {
        let Actor::Human(owner) = &self.scope.admission.actor else {
            return Err(fail(
                StoreErrorCode::ScopeMismatch,
                "retained project lookup requires the owner",
            ));
        };
        if self.scope.admission.scope != Scope::Registry
            || !matches!(self.scope.visibility, Visibility::Owner)
        {
            return Err(fail(
                StoreErrorCode::ScopeMismatch,
                "retained project lookup requires owner registry scope",
            ));
        }
        let (predicate, selector) = match query {
            RemovedProjectQuery::Name(name) => ("json_extract(a.facts,'$.name')=?", name),
            RemovedProjectQuery::Root(root) => (
                "EXISTS(SELECT 1 FROM json_each(a.facts,'$.roots') r WHERE json_extract(r.value,'$.path')=json(?))",
                codec::encode(&root)?,
            ),
        };
        self.list_heads(
            "projects",
            "first_seq",
            &format!("state='removed' AND EXISTS(SELECT 1 FROM aux_data a WHERE a.event_seq=projects.first_seq AND json_extract(a.facts,'$.owner')=? AND {predicate})"),
            vec![
                rusqlite::types::Value::Text(owner.as_str().into()),
                rusqlite::types::Value::Text(selector),
            ],
            budget,
        )
    }
}
