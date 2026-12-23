//! Following Git's index. Git rewrites it for a plain `git status` too, so a
//! new one is compared with the last by the names it tracks, and the tree is
//! walked again only when a name that came or went is one the rules decide
//! differently for a tracked file.
use super::Engine;
use crate::service::reconcile;
use se_atlas::index::git::{Repository, Tracked};
use std::cmp::Ordering;

impl Engine<'_> {
    /// Git replaced its index: catch up if that changes what belongs here.
    pub(super) fn notice_tracked(&mut self) {
        let now = self.source.repository("");
        let before = std::mem::replace(&mut self.repository, now.clone());
        if self.moves_a_file(before.as_deref(), now.as_deref()) {
            self.ignores.clear();
            self.lose();
        }
    }

    fn moves_a_file(&mut self, before: Option<&Repository>, now: Option<&Repository>) -> bool {
        let (before, now) = match (before, now) {
            (None, None) => return false,
            (Some(before), Some(now)) if std::ptr::eq(before, now) => return false,
            (Some(before), Some(now)) if before.same_rules(now) => (before, now),
            _ => return true,
        };
        let (Some(before), Some(now)) = (before.tracked(), now.tracked()) else {
            return before.tracked.is_ok() != now.tracked.is_ok();
        };
        let changed = differing(before, now);
        self.ignores.clear();
        changed.iter().any(|path| {
            let wanted = !self.ignores.ignored(&self.source, path);
            match self.store.holds(path) {
                Ok(held) if held == wanted => false,
                Ok(true) | Err(_) => true,
                Ok(false) => !matches!(reconcile::stat(&self.source, path), Ok(None)),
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
