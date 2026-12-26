//! Which checkout a question is about, by the folder it is asked from: the
//! project's own, another Git worktree of it, or neither. Such a worktree is
//! indexed on its first question. Its index is deleted again once its folder
//! is gone or its questions have stopped; a new host deletes what is left.
use super::*;
use crate::atlas_runtime::read_port::{KnownPlace, Place};
use se_repository::linked_at;
use std::time::SystemTime;

/// Such worktrees indexed at once, over all projects. One in use is never
/// pushed out for another: each would index again and again.
const OPEN: usize = 6;
/// One with no question for this long is closed.
const IDLE: Duration = Duration::from_secs(20 * 60);
/// How often the folders are looked at.
const LOOK: Duration = Duration::from_secs(60);

/// When Git linked the worktree at `top`; absent where none is. Only linked
/// worktrees and submodules have a file for their `.git`.
fn made(top: &Path) -> Option<SystemTime> {
    let link = std::fs::symlink_metadata(top.join(".git")).ok()?;
    link.is_file().then(|| link.modified().ok()).flatten()
}

impl Service {
    /// Purely in-memory match against registered roots without filesystem or libgit2 I/O.
    pub(crate) fn known_place_of(&self, project: &ProjectId, folder: &Path) -> Result<KnownPlace> {
        if !self.enabled {
            return Ok(KnownPlace::Saved);
        }
        let roots = self.roots()?;
        let saved = roots.iter().find(|known| known.is_saved_root_of(project));
        if saved.is_none_or(|first| first.spec.source == folder) {
            return Ok(KnownPlace::Saved);
        }
        if let Some(known) = roots
            .iter()
            .find(|known| &known.spec.project == project && known.spec.source == folder)
        {
            return Ok(KnownPlace::Known(known.spec.root.clone()));
        }
        Ok(KnownPlace::NeedsResolve)
    }

    pub(crate) fn place_of(&self, project: &ProjectId, folder: &Path) -> Result<Place> {
        let saved: Vec<PathBuf> = self
            .roots()?
            .iter()
            .filter(|known| known.is_saved_root_of(project))
            .map(|known| known.spec.source.clone())
            .collect();
        let first = saved.first().filter(|first| *first != folder);
        let Some(first) = first.filter(|_| self.enabled) else {
            return Ok(Place::default());
        };
        let folder = se_proc::canonicalize_path(folder).unwrap_or_else(|_| folder.to_owned());
        let why = match self.worktree_at(project, &saved, &folder)? {
            Some(Ok(root)) => return Ok((Some(root), None)),
            // A clone or submodule inside the project is indexed with it.
            None if saved.iter().any(|root| folder.starts_with(root)) => {
                return Ok(Place::default());
            }
            Some(Err(why)) => format!(" ({why})"),
            None => String::new(),
        };
        let (first, folder) = (first.display(), folder.display());
        let about = format!(
            "this answer is about {first}; {folder} is not in this index{why}, so use grep there"
        );
        Ok((None, Some(about)))
    }

    /// The project's linked worktree that `folder` is in, if it is in one.
    fn worktree_at(
        &self,
        project: &ProjectId,
        saved: &[PathBuf],
        folder: &Path,
    ) -> Result<Option<Opened>> {
        let top = folder.ancestors().find(|at| at.join(".git").exists());
        let new = |top: &&Path| made(top).is_some() && saved.iter().all(|root| root != top);
        let Some(top) = top.filter(new) else {
            return Ok(None);
        };
        let mut roots = self.roots()?;
        let at_top =
            |known: &&mut Registered| &known.spec.project == project && known.spec.source == top;
        if let Some(known) = roots.iter_mut().find(at_top) {
            let id = known.spec.root.clone();
            if let RootOrigin::Asked { last, made: was } = &mut known.origin {
                if *was != made(top) {
                    self.close_from(&mut roots, project, &id)?;
                    self.interests.wake_owner();
                    return Ok(Some(Err(STILL_CLOSING.into())));
                }
                *last = Instant::now();
            }
            return Ok(Some(Ok(id)));
        }
        drop(roots);
        for root in saved {
            match linked_at(root, top) {
                Ok(Some(worktree)) => return self.open_asked(project, &worktree).map(Some),
                Ok(None) => {}
                Err(why) => return Ok(Some(Err(why))),
            }
        }
        Ok(None)
    }

    fn open_asked(&self, project: &ProjectId, worktree: &ManagedWorktree) -> Result<Opened> {
        let spec = spec(project, worktree, &self.home)?;
        let roots = self.roots()?;
        let asked = |known: &&Registered| matches!(known.origin, RootOrigin::Asked { .. });
        if roots.iter().filter(asked).count() >= OPEN {
            return Ok(Err(format!("{OPEN} other worktrees are in use")));
        }
        let origin = RootOrigin::Asked {
            last: Instant::now(),
            made: made(&worktree.path),
        };
        self.open_worktree(roots, spec, origin)
    }

    /// Close the worktrees whose folder is gone or whose questions stopped.
    pub(in super::super) fn close_unasked(&self, now: Instant, pass: &mut Pass) -> Result<()> {
        let mut roots = self.roots()?;
        let mut done = Vec::new();
        for known in roots.iter() {
            if let RootOrigin::Asked { last, made: was } = &known.origin {
                let idle = now.saturating_duration_since(*last) >= IDLE;
                if idle || *was != made(&known.spec.source) {
                    done.push((known.spec.project.clone(), known.spec.root.clone()));
                } else {
                    pass.schedule(now + LOOK);
                }
            }
        }
        for (project, root) in done {
            self.close_from(&mut roots, &project, &root)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Check = std::result::Result<(), Box<dyn std::error::Error>>;

    /// Too long without a question ends a worktree's index; a saved root and
    /// one asked a moment ago stay, and the loop comes back to look again.
    #[test]
    fn a_worktree_nobody_asks_about_is_closed() -> Check {
        let home = std::env::temp_dir().join(format!("se-atlas-idle-{}", std::process::id()));
        let service = Service::new(
            &home,
            HumanId::from_parts(1, [2; 10])?,
            false,
            Arc::default(),
        )?;
        let project = ProjectId::from_parts(1, [1; 10])?;
        let now = Instant::now();
        for (name, last) in [("quiet", now), ("busy", now + IDLE)] {
            let top = home.join(name);
            std::fs::create_dir_all(&top)?;
            std::fs::write(top.join(".git"), "gitdir: elsewhere\n")?;
            let worktree = ManagedWorktree {
                root: home.clone(),
                path: top.clone(),
                branch: name.into(),
                base: "0".repeat(40),
            };
            let origin = RootOrigin::Asked {
                last,
                made: made(&top),
            };
            let spec = spec(&project, &worktree, &service.home)?;
            service.roots()?.push(Registered {
                spec,
                origin,
                root: None,
            });
        }
        let mut pass = Pass::default();
        service.close_unasked(now + IDLE, &mut pass)?;
        let left: Vec<_> = service
            .roots()?
            .iter()
            .map(|known| known.spec.source.clone())
            .collect();
        assert_eq!(left, [home.join("busy")]);
        assert_eq!(pass.next, Some(now + IDLE + LOOK));
        assert_eq!(
            service.closing()?.len(),
            1,
            "its index folder is deleted next"
        );
        std::fs::remove_dir_all(home)?;
        Ok(())
    }
}
