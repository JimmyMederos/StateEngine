//! One owner-installed read port. No root activation, worker or authoritative
//! snapshot is created by this handoff. Explicit queries may notify the
//! existing background owner of project interest.
#[cfg(feature = "listener")]
use super::read_slot::{Bounded, ReadSlot};
use super::record_fence::*;
use se_repository::managed_worktree::ManagedWorktree;
use se_types::{
    AgentId, NativePath, ProjectId, Result, SeError,
    code::{IndexSummary, RootId},
};
use std::sync::{Arc, OnceLock};
#[cfg(feature = "listener")]
use std::time::Instant;

/// The root a question is about, when not the project's saved one; and what
/// its answer says first, when the folder it was asked from is not indexed.
pub type Place = (Option<RootId>, Option<String>);

/// Non-blocking in-memory folder match against already-registered roots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KnownPlace {
    /// Folder matches the project's saved root (or no separate resolution is needed).
    Saved,
    /// Folder matches an already-opened worktree root.
    Known(RootId),
    /// Folder needs blocking filesystem/git2 resolution.
    NeedsResolve,
}

/// Object-safe owner-loop handoff: summaries and the v5 engine for admitted
/// queries. No cache connection is lent across this boundary.
pub trait AtlasReadPort: Send + Sync {
    /// A retained disabled controller still serves explicit availability errors.
    fn is_enabled(&self) -> bool;
    /// Current project roots from the caller's authoritative read snapshot.
    fn observe_project(&self, _project: &ProjectId, _roots: &[se_store::Root]) -> Result<()> {
        Ok(())
    }
    /// Index one temporary agent's own worktree beside the project's saved
    /// roots and name its root. Repeating it is cheap; a worktree that is gone
    /// or no longer the recorded one is refused.
    fn observe_worktree(
        &self,
        _project: &ProjectId,
        _agent: &AgentId,
        _worktree: &ManagedWorktree,
    ) -> Result<RootId> {
        Err(se_core::scope::unreadable(
            "Atlas worktree",
            "this controller cannot index a temporary agent's worktree; restart the host",
        ))
    }
    /// Non-blocking in-memory check for whether `folder` already matches a
    /// registered root without touching the filesystem or libgit2.
    fn known_place(&self, _project: &ProjectId, _folder: &std::path::Path) -> Result<KnownPlace> {
        Ok(KnownPlace::Saved)
    }
    /// Which checkout a question asked from `folder` is about. A linked
    /// worktree starts being indexed here; repeating it is cheap.
    fn place(&self, _project: &ProjectId, _folder: &std::path::Path) -> Result<Place> {
        Ok(Place::default())
    }
    /// Stop indexing a temporary agent's worktree and delete its index,
    /// including one an earlier host left behind.
    fn release_worktree(
        &self,
        _project: &ProjectId,
        _worktree: &ManagedWorktree,
        _until: std::time::Instant,
    ) -> Result<()> {
        Ok(())
    }
    /// Refuse a root that is not one of the project's saved roots.
    fn require_saved_root(&self, _project: &ProjectId, _root: &RootId) -> Result<()> {
        Ok(())
    }
    /// Signal an admitted query's project without doing native work here.
    fn request_interest(&self, _project: &ProjectId, _root: Option<&RootId>) -> Result<()> {
        Ok(())
    }
    fn summary(&self, project: &ProjectId, root: Option<&RootId>) -> Result<IndexSummary>;
    /// The v5 engine serving this project's selected worktree.
    fn engine(
        &self,
        _project: &ProjectId,
        _root: Option<&RootId>,
    ) -> Result<Arc<crate::service::Root>> {
        Err(se_core::scope::unreadable(
            "Atlas engine",
            "this controller has no v5 engine; restart the host",
        ))
    }
    /// Status observes publication only; no cache opens or work is scheduled.
    fn status(
        &self,
        project: &ProjectId,
        root: Option<&RootId>,
    ) -> Result<se_types::Read<IndexSummary>> {
        self.summary(project, root)
            .map(|value| se_types::Read::Present { value })
    }
}
#[derive(Default)]
pub struct AtlasOwnerPort {
    reader: OnceLock<Arc<dyn AtlasReadPort>>,
    pub records: Arc<RecordFeedFence>,
    /// Optional enrichment reads, so a resume never waits past its deadline.
    #[cfg(feature = "listener")]
    enrichment: ReadSlot,
    /// The open work of resumed agents, one after the other.
    #[cfg(feature = "listener")]
    work: ReadSlot,
}
impl AtlasOwnerPort {
    pub(crate) fn observe_project(
        &self,
        project: &ProjectId,
        roots: &[se_store::Root],
    ) -> Result<()> {
        if let Some(reader) = self.reader.get() {
            reader.observe_project(project, roots)?;
        }
        Ok(())
    }
    pub fn observe_worktree(
        &self,
        project: &ProjectId,
        agent: &AgentId,
        worktree: &ManagedWorktree,
    ) -> Result<RootId> {
        self.reader
            .get()
            .ok_or_else(no_controller)?
            .observe_worktree(project, agent, worktree)
    }
    /// Non-blocking in-memory check for `folder` against registered roots.
    pub fn known_place(
        &self,
        project: &ProjectId,
        root: Option<&RootId>,
        folder: Option<&NativePath>,
    ) -> Result<KnownPlace> {
        if let Some(root) = root {
            return Ok(KnownPlace::Known(root.clone()));
        }
        match (self.reader.get(), folder) {
            (Some(reader), Some(folder)) => reader.known_place(project, &folder.to_local()?),
            _ => Ok(KnownPlace::Saved),
        }
    }
    /// What a question from `folder` is about; a chosen `root` is meant itself.
    pub fn place(
        &self,
        project: &ProjectId,
        root: Option<&RootId>,
        folder: Option<&NativePath>,
    ) -> Result<Place> {
        match (self.reader.get(), root, folder) {
            (Some(reader), None, Some(folder)) => reader.place(project, &folder.to_local()?),
            _ => Ok((root.cloned(), None)),
        }
    }
    /// Offload blocking `place` resolution onto Tokio's blocking thread pool.
    #[cfg(feature = "listener")]
    pub(crate) async fn place_blocking(
        &self,
        project: ProjectId,
        root: Option<RootId>,
        folder: Option<NativePath>,
    ) -> Result<Place> {
        if root.is_some() || folder.is_none() {
            return Ok((root, None));
        }
        if let Ok(KnownPlace::Saved) = self.known_place(&project, None, folder.as_ref()) {
            return Ok((None, None));
        }
        let Some(reader) = self.reader.get().cloned() else {
            return Ok((None, None));
        };
        let Some(folder) = folder else {
            return Ok((None, None));
        };
        let local = folder.to_local()?;
        tokio::task::spawn_blocking(move || reader.place(&project, &local))
            .await
            .map_err(|_| {
                se_core::scope::unreadable("Atlas worktree", "folder resolution aborted")
            })?
    }
    /// Nothing to release when this host has no controller.
    pub fn release_worktree(
        &self,
        project: &ProjectId,
        worktree: &ManagedWorktree,
        until: std::time::Instant,
    ) -> Result<()> {
        self.reader.get().map_or(Ok(()), |reader| {
            reader.release_worktree(project, worktree, until)
        })
    }
    #[cfg(feature = "listener")]
    pub(crate) fn require_saved_root(&self, project: &ProjectId, root: &RootId) -> Result<()> {
        self.reader
            .get()
            .ok_or_else(no_controller)?
            .require_saved_root(project, root)
    }
    /// Whether a controller is installed, enabled or not.
    pub fn is_installed(&self) -> bool {
        self.reader.get().is_some()
    }
    #[cfg(feature = "listener")]
    pub fn is_available(&self) -> bool {
        self.reader.get().is_some_and(|reader| reader.is_enabled())
    }
    pub fn status(
        &self,
        project: &ProjectId,
        root: Option<&RootId>,
    ) -> Result<se_types::Read<IndexSummary>> {
        match self.reader.get() {
            Some(reader) => reader.status(project, root),
            None => Ok(se_types::Read::Absent {
                checked: "No Atlas controller is installed in this host. Run the standalone host with `se up` to enable Atlas.".into(),
            }),
        }
    }
    pub(crate) fn request_interest(
        &self,
        project: &ProjectId,
        root: Option<&RootId>,
    ) -> Result<()> {
        if let Some(reader) = self.reader.get() {
            reader.request_interest(project, root)?;
        }
        Ok(())
    }
    pub fn summary(&self, project: &ProjectId, root: Option<&RootId>) -> Result<IndexSummary> {
        self.reader
            .get()
            .ok_or_else(no_controller)?
            .summary(project, root)
    }
    /// The engine an admitted query reads; never starts indexing itself.
    pub fn engine(
        &self,
        project: &ProjectId,
        root: Option<&RootId>,
    ) -> Result<Arc<crate::service::Root>> {
        self.reader
            .get()
            .ok_or_else(no_controller)?
            .engine(project, root)
    }
    /// Run an optional read on this port's one background slot, waiting for
    /// it no later than `deadline`.
    #[cfg(feature = "listener")]
    pub(crate) fn within<T: Send + 'static>(
        &self,
        deadline: Instant,
        read: impl FnOnce(&dyn AtlasReadPort) -> T + Send + 'static,
    ) -> Bounded<T> {
        let Some(reader) = self.reader.get().cloned() else {
            return Bounded::Failed(no_controller().body.message());
        };
        self.enrichment
            .within(deadline, move || read(reader.as_ref()))
    }
    /// The same behind any such read already running, on a slot of its own.
    #[cfg(feature = "listener")]
    pub(crate) fn queued<T: Send + 'static>(
        &self,
        deadline: Instant,
        read: impl FnOnce(&dyn AtlasReadPort) -> T + Send + 'static,
    ) -> Bounded<T> {
        let Some(reader) = self.reader.get().cloned() else {
            return Bounded::Failed(no_controller().body.message());
        };
        self.work.queued(deadline, move || read(reader.as_ref()))
    }
    #[cfg(feature = "listener")]
    pub fn install(&self, reader: Arc<dyn AtlasReadPort>) -> Result<()> {
        self.reader.set(reader).map_err(|_| {
            SeError::invalid(
                "Atlas read port",
                "one controller installation before host publication",
            )
        })
    }
}
fn no_controller() -> SeError {
    SeError::new(se_types::Detail::FeatureUnavailable(
        se_types::details::FeatureUnavailable {
            subject: "Atlas".into(),
            reason: "no Atlas controller is installed in this host".into(),
            next_step:
                "Run the standalone host with `se up` using the same --home to enable Atlas.".into(),
        },
    ))
}

#[cfg(all(test, feature = "listener"))]
mod availability_tests {
    use super::*;
    struct Stub(bool);
    impl AtlasReadPort for Stub {
        fn is_enabled(&self) -> bool {
            self.0
        }
        fn summary(&self, _: &ProjectId, _: Option<&RootId>) -> Result<IndexSummary> {
            Err(se_core::scope::unreadable("stub", "no summary"))
        }
    }
    /// Bug: PR 186 — a retained disabled controller advertised Atlas tools.
    #[test]
    fn availability_follows_installation_and_the_controller_switch() -> Result<()> {
        let absent = AtlasOwnerPort::default();
        assert!(!absent.is_available(), "no controller installed");
        let disabled = AtlasOwnerPort::default();
        disabled.install(Arc::new(Stub(false)))?;
        assert!(!disabled.is_available(), "disabled controller advertised");
        let enabled = AtlasOwnerPort::default();
        enabled.install(Arc::new(Stub(true)))?;
        assert!(enabled.is_available(), "enabled controller hidden");
        Ok(())
    }

    #[test]
    fn absent_controller_refuses_with_feature_unavailable_and_actionable_status() -> Result<()> {
        let absent = AtlasOwnerPort::default();
        let project = ProjectId::from_parts(1, [7; 10])?;
        let status = absent.status(&project, None)?;
        assert!(
            matches!(status, se_types::Read::Absent { checked } if checked.contains("No Atlas controller") && checked.contains("se up")),
            "absent controller status must name the missing controller and a working next step"
        );
        for result in [
            absent.summary(&project, None).map(|_| ()),
            absent.engine(&project, None).map(|_| ()),
        ] {
            let error = result.err().ok_or_else(|| {
                SeError::invalid(
                    "absent controller",
                    "an explicit FeatureUnavailable refusal",
                )
            })?;
            assert!(
                matches!(
                    error.body.detail(),
                    se_types::Detail::FeatureUnavailable(detail)
                        if detail.next_step.contains("se up")
                ),
                "unexpected absent controller error: {error:?}"
            );
        }
        Ok(())
    }
}
