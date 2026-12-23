//! Walks of a diff's likely targets, run beside the search for what became of
//! its names: which targets stand is certain only once that has ended, and
//! nearly always it is these.
use se_atlas::{errors::AtlasResult, query::threads::in_order};
use se_types::code::AtlasTarget;
use std::{
    sync::{Mutex, MutexGuard, OnceLock, PoisonError},
    time::{Duration, Instant},
};

/// What the per-target walks may spend together.
#[derive(Clone, Copy)]
pub(super) struct Work {
    /// None begins later than this.
    pub limit: Duration,
    /// Walks that run at once. Each may read files on threads of its own.
    pub threads: usize,
}

pub(super) struct Ahead<T> {
    work: Work,
    /// When the first walk began.
    begun: OnceLock<Instant>,
    walked: Mutex<Vec<(AtlasTarget, AtlasResult<T>)>>,
}

impl<T: Send> Ahead<T> {
    pub fn new(work: Work) -> Self {
        Self {
            work,
            begun: OnceLock::new(),
            walked: Mutex::default(),
        }
    }

    /// Walk each of `targets` that the time limit allows.
    pub fn walk(
        &self,
        targets: &[AtlasTarget],
        walk: impl Fn(&AtlasTarget) -> AtlasResult<T> + Sync,
    ) {
        in_order(targets, self.work.threads, 1, |target| {
            if self.on_time() {
                let found = walk(target);
                self.walked().push((target.clone(), found));
            }
        });
    }

    /// The walk of each of `targets`, in their order, begun now unless it was
    /// run ahead. The outer `None` is one whose thread died, the inner one
    /// that the time limit left out.
    pub fn finish(
        &self,
        targets: &[AtlasTarget],
        walk: impl Fn(&AtlasTarget) -> AtlasResult<T> + Sync,
    ) -> Vec<Option<Option<AtlasResult<T>>>> {
        in_order(targets, self.work.threads, 1, |target| {
            self.take(target)
                .or_else(|| self.on_time().then(|| walk(target)))
        })
    }

    fn on_time(&self) -> bool {
        self.begun.get_or_init(Instant::now).elapsed() < self.work.limit
    }

    fn take(&self, target: &AtlasTarget) -> Option<AtlasResult<T>> {
        let mut walked = self.walked();
        let at = walked.iter().position(|(known, _)| known == target)?;
        Some(walked.swap_remove(at).1)
    }

    /// Every hold is one whole push or removal, so poison cannot tear it.
    fn walked(&self) -> MutexGuard<'_, Vec<(AtlasTarget, AtlasResult<T>)>> {
        self.walked.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use se_types::code::RelativePath;

    #[test]
    fn a_walk_run_ahead_is_not_repeated_nor_lost_to_the_time_limit() -> se_types::Result<()> {
        let file = |name: &str| RelativePath::new(name).map(AtlasTarget::File);
        let (known, whole) = (file("src/a.rs")?, file("src/b.rs")?);
        let calls = Mutex::new(Vec::new());
        let walk = |target: &AtlasTarget| {
            calls
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(target.clone());
            Ok(target.clone())
        };
        let mut ahead = Ahead::new(Work {
            limit: Duration::from_secs(60),
            threads: 2,
        });
        ahead.walk(std::slice::from_ref(&known), walk);
        let targets = [whole.clone(), known.clone()];
        let found = ahead.finish(&targets, walk);
        assert_eq!(
            found
                .into_iter()
                .flatten()
                .flatten()
                .collect::<Result<Vec<_>, _>>()?,
            targets
        );
        ahead.walk(std::slice::from_ref(&known), walk);
        ahead.work.limit = Duration::ZERO;
        let late = ahead.finish(&targets, walk);
        assert!(matches!(&late[..], [Some(None), Some(Some(Ok(target)))] if *target == known));
        let calls = calls.into_inner().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(calls, [known.clone(), whole, known]);
        Ok(())
    }
}
