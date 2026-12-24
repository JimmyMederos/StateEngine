//! Following what Git says. It rewrites its index for a plain `git status`
//! too, so a new one is compared with the last by the names it tracks, and the
//! tree is walked again only when a name that came or went is one the rules
//! decide differently for a tracked file, or when an ignore file kept outside
//! the folder changed.
use super::Engine;
use crate::service::reconcile;
use se_atlas::index::git::{Repository, Tracked};
use std::{cmp::Ordering, collections::BTreeSet};

/// Repositories looked at each time; further nested ones wait for a walk.
const FOLLOWED: usize = 64;

impl Engine<'_> {
    /// Look at Git's files again: catch up if they change what belongs here.
    pub(super) fn notice_tracked(&mut self) {
        let mut folders: BTreeSet<String> = self.repositories.keys().cloned().collect();
        folders.insert(String::new());
        for folder in folders.into_iter().take(FOLLOWED) {
            let now = self.source.repository(&folder);
            let before = self.repositories.remove(&folder);
            if self.moves_a_file(&folder, before.as_deref(), now.as_deref()) {
                self.lose();
            }
            self.repositories.extend(now.map(|now| (folder, now)));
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
