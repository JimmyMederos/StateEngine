//! The owner's read port: summaries and engines for admitted queries. No
//! query starts a build; registering a worktree only starts its writer.
use super::*;
use crate::atlas_runtime::read_port::{AtlasReadPort, KnownPlace, Place};
use se_repository::managed_worktree::ManagedWorktree;
use se_types::code::{Coverage, IndexState, IndexSummary};

impl Service {
    fn disabled_summary(spec: &RootSpec) -> IndexSummary {
        IndexSummary {
            project: spec.project.clone(),
            root: spec.root.clone(),
            epoch: None,
            generation: None,
            state: IndexState::Disabled,
            coverage: Coverage::default(),
            memory: None,
            worktree: spec.worktree.clone(),
        }
    }
}

impl AtlasReadPort for Service {
    fn is_enabled(&self) -> bool {
        self.enabled
    }

    fn observe_project(&self, project: &ProjectId, roots: &[se_store::Root]) -> Result<()> {
        let changed = self.register(project, roots::specs(project, roots, &self.home)?)?;
        if changed && self.enabled {
            self.interests.wake_owner();
        }
        Ok(())
    }

    fn observe_worktree(
        &self,
        project: &ProjectId,
        agent: &AgentId,
        worktree: &ManagedWorktree,
    ) -> Result<RootId> {
        self.register_worktree(project, agent, worktree)
    }

    fn known_place(&self, project: &ProjectId, folder: &std::path::Path) -> Result<KnownPlace> {
        self.known_place_of(project, folder)
    }

    fn place(&self, project: &ProjectId, folder: &std::path::Path) -> Result<Place> {
        self.place_of(project, folder)
    }

    fn release_worktree(
        &self,
        project: &ProjectId,
        worktree: &ManagedWorktree,
        until: Instant,
    ) -> Result<()> {
        self.discard_worktree(project, worktree, until)
    }

    fn require_saved_root(&self, project: &ProjectId, root: &RootId) -> Result<()> {
        let roots = self.roots()?;
        let saved = |known: &Registered| known.is_saved_root_of(project);
        if roots.iter().any(|r| saved(r) && &r.spec.root == root) {
            return Ok(());
        }
        Err(not_registered())
    }

    fn request_interest(&self, project: &ProjectId, _root: Option<&RootId>) -> Result<()> {
        if self.enabled {
            self.interests.interest(project)?;
        }
        Ok(())
    }

    fn status(
        &self,
        project: &ProjectId,
        selected: Option<&RootId>,
    ) -> Result<se_types::Read<IndexSummary>> {
        let registered = self
            .roots()?
            .iter()
            .any(|registered| registered.is_saved_root_of(project));
        if !registered {
            return Ok(se_types::Read::Unknown {
                what: "Atlas has not observed this project's registration yet; a query starts indexing and status shows progress.".into(),
            });
        }
        self.summary(project, selected)
            .map(|value| se_types::Read::Present { value })
    }

    fn summary(&self, project: &ProjectId, selected: Option<&RootId>) -> Result<IndexSummary> {
        match self.select(project, selected)? {
            (_, Some(root)) => root.summary(),
            (spec, None) => Ok(Self::disabled_summary(&spec)),
        }
    }

    fn engine(&self, project: &ProjectId, selected: Option<&RootId>) -> Result<Arc<Root>> {
        self.select(project, selected)?.1.ok_or_else(|| {
            SeError::invalid(
                "Atlas reader",
                "an enabled registered root; set [atlas] enabled = true and restart the host",
            )
        })
    }
}
