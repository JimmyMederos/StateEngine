//! Following what Git says. It rewrites its index for a plain `git status`
//! too, so a new one is compared with the last by the names it tracks, and the
//! tree is walked again only when a name that came or went is one the rules
//! decide differently for a tracked file, or when an ignore file kept outside
//! the folder changed.
use super::Engine;
use crate::service::reconcile;
use se_atlas::index::git::{Repository, Tracked};
use std::cmp::Ordering;

/// Repositories looked at each time; further nested ones wait for a walk.
const FOLLOWED: usize = 64;

impl Engine<'_> {
    /// Look at Git's files again: catch up if they change what belongs here.
    pub(super) fn notice_tracked(&mut self) {
        let mut nested = self.source.judged_folders();
        nested.retain(|folder| !folder.is_empty());
        nested.truncate(FOLLOWED);
        for folder in nested.iter().map(String::as_str).chain([""]) {
            let [before, now] = self.source.look(folder);
            if self.moves_a_file(folder, before.as_deref(), now.as_deref()) {
                self.lose();
            }
        }
    }

    fn moves_a_file(
        &mut self,
        folder: &str,
        before: Option<&Repository>,
        now: Option<&Repository>,
    ) -> bool {
        let (before, now) = match (before, now) {
            (None, None) => return false,
            (Some(before), Some(now)) if std::ptr::eq(before, now) => return false,
            (Some(before), Some(now)) if before.same_rules(now) => (before, now),
            _ => return true,
        };
        let (Some(before), Some(now)) = (before.tracked(), now.tracked()) else {
            return before.tracked.is_ok() != now.tracked.is_ok();
        };
        let start = if folder.is_empty() { "" } else { "/" };
        differing(before, now).iter().any(|name| {
            let path = format!("{folder}{start}{name}");
            let wanted = !self.ignores.ignored(&self.source, &path);
            match self.store.holds(&path) {
                Ok(held) if held == wanted => false,
                Ok(true) | Err(_) => true,
                Ok(false) => !matches!(reconcile::stat(&self.source, &path), Ok(None)),
            }
        })
    }
}

/// Names exactly one of two sorted lists holds. One that is not UTF-8 is
/// never indexed, so it cannot matter here.
fn differing(before: &Tracked, now: &Tracked) -> Vec<String> {
    let (mut left, mut right) = (before.iter().peekable(), now.iter().peekable());
    let mut out = Vec::new();
    loop {
        let order = match (left.peek(), right.peek()) {
            (None, None) => return out,
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (Some((a, _)), Some((b, _))) => a.cmp(b),
        };
        let only = match order {
            Ordering::Less => left.next(),
            Ordering::Greater => right.next(),
            Ordering::Equal => {
                left.next();
                right.next();
                None
            }
        };
        if let Some(name) = only.and_then(|(name, _)| std::str::from_utf8(name).ok()) {
            out.push(name.to_owned());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::{
        dirty::Change,
        root::{RootSpec, Shared},
    };
    use se_types::{ProjectId, code::RootId};
    use std::{path::PathBuf, process::Command};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    struct Repo(PathBuf);

    impl Drop for Repo {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    impl Repo {
        fn git(&self, args: &[&str]) -> TestResult {
            let done = Command::new("git")
                .arg("-C")
                .arg(&self.0)
                .args(args)
                .output()?;
            let said = String::from_utf8_lossy(&done.stderr).into_owned();
            done.status.success().then_some(()).ok_or(said.into())
        }

        /// Have Git track the ignored file, or not.
        fn track(&self, tracked: bool) -> TestResult {
            match tracked {
                true => self.git(&["add", "-f", "gen/a.rs"]),
                false => self.git(&["rm", "-q", "--cached", "-f", "gen/a.rs"]),
            }
        }
    }

    /// Git's list changes, a file is written, and the list changes back, all
    /// before the first change is noticed. What was judged in between must
    /// not stay.
    #[test]
    fn a_list_that_changed_and_changed_back_leaves_nothing_wrong() -> TestResult {
        for tracked in [false, true] {
            let name = format!("se-atlas-back-{tracked}-{}", std::process::id());
            let repo = Repo(std::env::temp_dir().join(name));
            std::fs::create_dir_all(repo.0.join("source/gen"))?;
            let repo = Repo(std::fs::canonicalize(repo.0.join("source"))?);
            repo.git(&["init", "-q"])?;
            std::fs::write(repo.0.join(".gitignore"), "gen/\n")?;
            std::fs::write(repo.0.join("gen/a.rs"), "fn first() {}\n")?;
            repo.git(&["add", ".gitignore"])?;
            if tracked {
                repo.track(true)?;
            }
            let (shared, _mailbox) = Shared::new(RootSpec {
                worktree: None,
                project: ProjectId::from_parts(1_700_000_000_000, [5; 10])?,
                root: RootId::from_parts(1_700_000_000_000, [6; 10])?,
                source: repo.0.clone(),
                directory: repo.0.with_extension("index"),
            });
            let mut engine = Engine::open(&shared)?;
            engine.prepare()?;
            assert_eq!(engine.store.holds("gen/a.rs")?, tracked);

            repo.track(!tracked)?;
            std::fs::write(repo.0.join("gen/a.rs"), "fn second() {}\n")?;
            shared.dirty()?.mark("gen/a.rs", Change::Modified);
            engine.flush();
            repo.track(tracked)?;
            engine.notice_tracked();
            engine.flush();
            assert_eq!(
                engine.store.holds("gen/a.rs")?,
                tracked,
                "tracked {tracked}"
            );
            if let Some(watcher) = engine.watcher.take() {
                watcher.stop();
            }
        }
        Ok(())
    }
}
