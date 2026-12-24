//! Temporary agents' own worktrees beside the project's saved roots. The
//! catalogue never lists them: each is registered for its agent, and ended
//! when the host settles that worktree or the agent retires. Ending one stops
//! its writer and watcher, then deletes its index folder.
mod folders;
use super::*;
use se_core::admission::read_scope;
use se_repository::managed_worktree::{self as managed, ManagedWorktree};
use se_types::code::DescribedWorktree;
use sha2::{Digest, Sha256};
use std::{path::Path, sync::TryLockError};

/// The time part of every worktree root's ID. Saved roots use another, so the
/// two kinds never collide and a leftover index folder says which kind it was.
const WORKTREE_ID_MILLIS: u64 = 2;
const AGENT_PAGE: u32 = 100;
const STILL_CLOSING: &str = "its earlier index is still closing; retry shortly";
/// A worktree's root, or why it has none.
type Opened = std::result::Result<RootId, String>;
/// Pause between looks at a release another thread is finishing.
const RELEASE_LOOK: Duration = Duration::from_millis(5);

/// A released root on its way out. It stays listed until its folder is gone,
/// so no new writer opens a store the old one still holds.
pub(super) struct Closing {
    id: RootId,
    directory: PathBuf,
    root: Option<Arc<Root>>,
    attempts: usize,
    /// When the owner loop next tries; absent once its retries are used up.
    due: Option<Instant>,
    /// A thread is closing it now.
    held: bool,
}

/// The one root and index folder a worktree always gets.
fn spec(project: &ProjectId, worktree: &ManagedWorktree, home: &Path) -> Result<RootSpec> {
    se_types::validate_id_filename(project.as_str(), "Atlas project ID")?;
    if !worktree.path.is_absolute() {
        return Err(SeError::invalid(
            "Atlas worktree",
            "an absolute recorded path",
        ));
    }
    let path = se_types::NativePath::from_local(worktree.path.clone())?;
    let key = serde_json::to_vec(&path)
        .map_err(|error| SeError::invalid("Atlas worktree", &error.to_string()))?;
    let mut digest = Sha256::new();
    digest.update(b"StateEngine Atlas delegate worktree root v1\0");
    digest.update(project.as_str().as_bytes());
    digest.update(&key);
    let hash = digest.finalize();
    let mut entropy = [0; 10];
    entropy.copy_from_slice(&hash[..10]);
    let root = RootId::from_parts(WORKTREE_ID_MILLIS, entropy)?;
    Ok(RootSpec {
        project: project.clone(),
        directory: home.join(project.as_str()).join(root.as_str()),
        root,
        source: worktree.path.clone(),
        worktree: Some(DescribedWorktree {
            path: worktree.path.display().to_string(),
            base: worktree.base.clone(),
        }),
    })
}

/// Whether an index folder's name is a worktree root's ID.
fn worktree_root(name: &std::ffi::OsStr) -> Option<RootId> {
    let id: RootId = name.to_str()?.parse().ok()?;
    let bytes = id.canonical_bytes().ok()??;
    let stamp = WORKTREE_ID_MILLIS.to_be_bytes();
    (bytes.get(..6) == stamp.get(2..)).then_some(id)
}

fn refused(worktree: &ManagedWorktree, reason: &str) -> SeError {
    se_core::scope::unreadable_with(
        "this agent's Atlas worktree",
        &format!("{}: {reason}", worktree.path.display()),
        "This agent's own worktree cannot be read, and Atlas does not answer from another checkout in its place. Restore the worktree and retry, or pass an explicit root to read a different one.",
    )
}

impl Service {
    fn closing(&self) -> Result<MutexGuard<'_, Vec<Closing>>> {
        self.closing.lock().map_err(|_| busy())
    }

    pub(super) fn closing_roots(&self) -> Result<Vec<Arc<Root>>> {
        let closing = self.closing()?;
        Ok(closing
            .iter()
            .filter_map(|last| last.root.clone())
            .collect())
    }

    /// Register `agent`'s recorded worktree and name its root. A folder that
    /// is gone, or is not this project's own linked worktree, is refused.
    pub(super) fn register_worktree(
        &self,
        project: &ProjectId,
        agent: &AgentId,
        worktree: &ManagedWorktree,
    ) -> Result<RootId> {
        let spec = spec(project, worktree, &self.home)?;
        let id = spec.root.clone();
        let known = self.roots()?.iter().any(|known| known.spec == spec);
        if known && std::fs::symlink_metadata(&spec.source).is_ok_and(|found| found.is_dir()) {
            return Ok(id);
        }
        match managed::is_linked(worktree) {
            Ok(true) => {}
            Ok(false) => return Err(refused(worktree, "the folder is gone")),
            Err(reason) => return Err(refused(worktree, &reason)),
        }
        let origin = RootOrigin::DelegateWorktree(agent.clone());
        let opened = self.open_worktree(self.roots()?, spec, origin)?;
        opened.map_err(|why| refused(worktree, &why))
    }

    /// Index `spec`'s worktree for `origin`, whatever it was indexed for
    /// before; or say why not.
    fn open_worktree(
        &self,
        mut roots: MutexGuard<'_, Vec<Registered>>,
        spec: RootSpec,
        origin: RootOrigin,
    ) -> Result<Opened> {
        let id = spec.root.clone();
        if let Some(known) = roots.iter_mut().find(|known| known.spec.root == id) {
            (known.spec, known.origin) = (spec, origin);
            return Ok(Ok(id));
        }
        if self.closing()?.iter().any(|last| last.id == id) {
            return Ok(Err(STILL_CLOSING.into()));
        }
        let project = spec.project.clone();
        let root = self.start_root(&spec)?;
        roots.push(Registered { spec, origin, root });
        drop(roots);
        if self.enabled {
            self.need_feed([project])?;
            self.interests.wake_owner();
        }
        Ok(Ok(id))
    }

    /// Stop `worktree`'s index and delete its folder before `until`. What does
    /// not finish stays listed, and the owner loop retries it.
    pub(super) fn discard_worktree(
        &self,
        project: &ProjectId,
        worktree: &ManagedWorktree,
        until: Instant,
    ) -> Result<()> {
        let spec = spec(project, worktree, &self.home)?;
        self.begin_closing(&spec.project, &spec.root)?;
        loop {
            if let Some((directory, root)) = self.hold(&spec.root)? {
                return self.close_held(&spec.root, &directory, root, until);
            }
            if !self.closing()?.iter().any(|last| last.id == spec.root) {
                return Ok(());
            }
            if Instant::now() >= until {
                return Err(refused(worktree, "its index did not close in time"));
            }
            std::thread::sleep(RELEASE_LOOK);
        }
    }

    /// Move one worktree root, or the folder an earlier host left for it, to
    /// the closing list. Its writer is told to stop at once.
    fn begin_closing(&self, project: &ProjectId, id: &RootId) -> Result<()> {
        self.close_from(&mut *self.roots()?, project, id)
    }

    fn close_from(
        &self,
        roots: &mut Vec<Registered>,
        project: &ProjectId,
        id: &RootId,
    ) -> Result<()> {
        let mut closing = self.closing()?;
        let at = roots.iter().position(|known| {
            &known.spec.root == id && !matches!(known.origin, RootOrigin::Project)
        });
        let root = at.and_then(|at| roots.swap_remove(at).root);
        if closing.iter().any(|last| &last.id == id) {
            return Ok(());
        }
        if let Some(root) = &root {
            root.signal_stop();
        }
        closing.push(Closing {
            directory: self.home.join(project.as_str()).join(id.as_str()),
            id: id.clone(),
            root,
            attempts: 0,
            due: Some(Instant::now()),
            held: false,
        });
        Ok(())
    }

    /// Take the exclusive right to close `id`, unless another thread has it.
    fn hold(&self, id: &RootId) -> Result<Option<(PathBuf, Option<Arc<Root>>)>> {
        let mut closing = self.closing()?;
        let free = |last: &&mut Closing| &last.id == id && !last.held;
        Ok(closing.iter_mut().find(free).map(|last| {
            last.held = true;
            (last.directory.clone(), last.root.clone())
        }))
    }

    fn close_held(
        &self,
        id: &RootId,
        directory: &Path,
        root: Option<Arc<Root>>,
        until: Instant,
    ) -> Result<()> {
        let unqueued = self.stop_feeding(id, until);
        let closed = root
            .map_or(Ok(()), |root| {
                root.join(until)?;
                root.close_handles()
            })
            .and(unqueued)
            .and_then(|()| match std::fs::remove_dir_all(directory) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(
                    se_core::scope::unreadable("Atlas worktree index removal", &error.to_string()),
                ),
                Ok(()) | Err(_) => Ok(()),
            });
        let mut closing = self.closing()?;
        if closed.is_ok() {
            closing.retain(|last| &last.id != id);
        } else if let Some(last) = closing.iter_mut().find(|last| &last.id == id) {
            last.held = false;
            last.due = feed::retry_delay(last.attempts).map(|delay| Instant::now() + delay);
            last.attempts += 1;
            // An idle owner loop sleeps without a timer until it is woken.
            self.interests.wake_owner();
        }
        closed
    }

    /// Take `id` out of the feed queue, waiting until `until` for a pass that
    /// is feeding. Call it with no other lock held.
    fn stop_feeding(&self, id: &RootId, until: Instant) -> Result<()> {
        loop {
            match self.pending_feed.try_lock() {
                Ok(mut pending) => {
                    pending.forget(id);
                    return Ok(());
                }
                Err(TryLockError::Poisoned(_)) => return Err(busy()),
                Err(TryLockError::WouldBlock) if Instant::now() >= until => {
                    return Err(SeError::invalid(
                        "Atlas worktree release",
                        "the record feed to finish its pass within the release bound",
                    ));
                }
                Err(TryLockError::WouldBlock) => std::thread::sleep(RELEASE_LOOK),
            }
        }
    }

    /// Close what is due, and come back for what failed.
    pub(super) fn finish_closing(&self, pass: &mut Pass) -> Result<()> {
        let now = Instant::now();
        let due: Vec<RootId> = self
            .closing()?
            .iter()
            .filter(|last| last.due.is_some_and(|at| at <= now))
            .map(|last| last.id.clone())
            .collect();
        for id in due {
            if let Some((directory, root)) = self.hold(&id)?
                && let Err(error) =
                    self.close_held(&id, &directory, root, Instant::now() + REPLACE_STOP)
            {
                report("Finished worktree's code index was not removed", &error);
            }
        }
        for last in self.closing()?.iter().filter(|last| !last.held) {
            if let Some(at) = last.due {
                pass.schedule(at);
            }
        }
        Ok(())
    }

    /// End the worktree roots of `projects` whose agents have retired. That
    /// is permanent, so an older snapshot can never end a live agent's root.
    pub(super) fn close_retired(&self, host: &dyn AtlasHost, projects: &[ProjectId]) -> Result<()> {
        for project in projects {
            let held: Vec<(AgentId, RootId)> = self
                .roots()?
                .iter()
                .filter(|known| &known.spec.project == project)
                .filter_map(|known| match &known.origin {
                    RootOrigin::DelegateWorktree(agent) => {
                        Some((agent.clone(), known.spec.root.clone()))
                    }
                    RootOrigin::Project | RootOrigin::Asked { .. } => None,
                })
                .collect();
            if held.is_empty() {
                continue;
            }
            let retired = self.read_project(host, project, |snapshot| {
                let mut retired = Vec::new();
                for (agent, root) in held {
                    if snapshot
                        .principal_retired(agent)
                        .map_err(|error| store_error(&error))?
                    {
                        retired.push(root);
                    }
                }
                Ok(retired)
            })?;
            for root in retired {
                self.begin_closing(project, &root)?;
            }
        }
        Ok(())
    }

    /// Register the worktree of every active temporary agent, as a new host
    /// must, then delete index folders whose agents are gone.
    pub(super) fn restore_worktrees(
        &self,
        host: &dyn AtlasHost,
        project: &ProjectId,
    ) -> Result<()> {
        let active = self.read_project(host, project, |snapshot| {
            let (mut found, mut after) = (Vec::new(), None);
            loop {
                let (agents, next) = snapshot
                    .active_ephemeral_agents(after, AGENT_PAGE)
                    .map_err(|error| store_error(&error))?;
                for record in agents {
                    // One unreadable record must not hide the others.
                    match crate::delegate_worktree::recorded(snapshot, project, &record.agent) {
                        Ok(Some((_, worktree))) => found.push((record.agent, worktree)),
                        Ok(None) => {}
                        Err(error) => report("Temporary agent's worktree is not known", &error),
                    }
                }
                match next {
                    Some(next) => after = Some(next),
                    None => return Ok(found),
                }
            }
        })?;
        for (agent, worktree) in active {
            if let Err(error) = self.register_worktree(project, &agent, &worktree) {
                report("Temporary agent's worktree is not indexed", &error);
            }
        }
        self.close_retired(host, std::slice::from_ref(project))?;
        self.sweep_leftovers(project)
    }

    fn sweep_leftovers(&self, project: &ProjectId) -> Result<()> {
        let unread = |error: std::io::Error| {
            se_core::scope::unreadable("Atlas worktree index folders", &error.to_string())
        };
        let entries = match std::fs::read_dir(self.home.join(project.as_str())) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(unread(error)),
        };
        for entry in entries {
            let Some(id) = worktree_root(&entry.map_err(unread)?.file_name()) else {
                continue;
            };
            // One lock for both, or a root registered in between would close.
            let mut roots = self.roots()?;
            if !roots.iter().any(|known| known.spec.root == id) {
                self.close_from(&mut roots, project, &id)?;
            }
        }
        Ok(())
    }

    fn read_project<T>(
        &self,
        host: &dyn AtlasHost,
        project: &ProjectId,
        read: impl FnOnce(&mut se_store::SqliteSnapshot) -> Result<T>,
    ) -> Result<T> {
        let admitted = admission(host, &self.owner, Scope::Project(project.clone()));
        let mut snapshot = host
            .checked_read_phase()?
            .into_snapshot(read_scope(&admitted))
            .map_err(|error| store_error(&error))?;
        let found = read(&mut snapshot);
        close_read(found, snapshot.close())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Check = std::result::Result<(), Box<dyn std::error::Error>>;

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A late query may still hold a closed root, but its queue entry and its
    /// open folder are gone: on Windows either would keep the worktree there.
    #[test]
    fn a_closed_worktree_leaves_the_feed_and_lets_go_of_its_folder() -> Check {
        let home = std::env::temp_dir().join(format!("se-atlas-close-{}", std::process::id()));
        std::fs::create_dir_all(home.join("worker"))?;
        let scratch = Scratch(home.clone());
        let home = se_proc::canonicalize_path(&home)?;
        let worktree = ManagedWorktree {
            root: home.clone(),
            path: home.join("worker"),
            branch: "se/delegate/worker".into(),
            base: "0".repeat(40),
        };
        let project = ProjectId::from_parts(1, [1; 10])?;
        let owner = HumanId::from_parts(1, [2; 10])?;
        let service = Service::new(&home, owner, true, Arc::default())?;
        let spec = spec(&project, &worktree, &service.home)?;
        let root = service.start_root(&spec)?.ok_or("an enabled service")?;
        let until = Instant::now() + Duration::from_secs(20);
        while root.is_preparing() && Instant::now() < until {
            std::thread::sleep(RELEASE_LOOK);
        }
        let folder = Arc::downgrade(&root.shared.source().ok_or("an open folder")?);
        service
            .pending_feed
            .lock()
            .map_err(|_| busy())?
            .update(std::slice::from_ref(&root), std::slice::from_ref(&project));
        service.roots()?.push(Registered {
            spec,
            origin: RootOrigin::DelegateWorktree(AgentId::from_parts(1, [3; 10])?),
            root: Some(root.clone()),
        });
        assert_eq!(Arc::strong_count(&root), 3, "registered, queued and held");

        service.discard_worktree(&project, &worktree, until)?;
        assert_eq!(Arc::strong_count(&root), 1, "only this test holds it");
        assert_eq!(folder.strong_count(), 0, "its folder is still open");
        drop(scratch);
        Ok(())
    }
}
