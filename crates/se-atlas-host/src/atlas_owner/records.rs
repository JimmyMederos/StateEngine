//! Feed one worktree's engine the next chunk of its project's committed
//! records. The ticket predates the core snapshot; only an exhausted feed
//! certifies this root and store epoch as current.
use super::*;
use crate::atlas_runtime::record_fence::RecordFeedScope;
use se_core::{admission::read_scope, ops::transcript::tool::ObservedPath};
use se_types::code::{IndexState, RelativePath};
use std::path::{Component, Path};

/// Bound for one feed chunk's write.
const FEED_WRITE: Duration = Duration::from_secs(1);

/// What one chunk did for a worktree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fed {
    /// Every committed record is in the store, certified for this ticket.
    Current,
    /// The feed reached the end with a durable coverage gap.
    Degraded,
    /// A chunk was written and more remain.
    More,
    /// A core write intervened or an opened root is waiting for recovery.
    Waiting,
    /// The writer is still opening its store.
    Opening,
    /// The writer is rebuilding its store; the feed waits, with backoff.
    Indexing,
    /// This writer stopped or failed before its store opened.
    Unavailable,
}

pub fn chunk(host: &dyn AtlasHost, owner: &HumanId, root: &Root) -> Result<Fed> {
    let Some(ticket) = host.records().ticket()? else {
        return Ok(Fed::Waiting);
    };
    if root.is_preparing() {
        return Ok(Fed::Opening);
    }
    let summary = root.summary()?;
    let Some(epoch) = summary.epoch else {
        return Ok(Fed::Unavailable);
    };
    match summary.state {
        IndexState::Closed => return Ok(Fed::Unavailable),
        IndexState::Unreadable { .. } => return Ok(Fed::Waiting),
        IndexState::ColdIndexing { .. } => return Ok(Fed::Indexing),
        _ => {}
    }
    let spec = root.spec();
    let admitted = admission(host, owner, Scope::Project(spec.project.clone()));
    let phase = host.checked_read_phase()?;
    let mut snapshot = phase
        .into_snapshot(read_scope(&admitted))
        .map_err(|e| store_error(&e))?;
    let result = (|| {
        let after = root.feed_cursor()?;
        let feed =
            crate::records::feed::next_with_paths(&mut snapshot, &admitted, after, &mut |path| {
                tool_path(root, path)
            })?;
        match feed {
            Some(feed) => {
                let exhausted = feed.complete;
                let receipt = root.apply_feed(feed, FEED_WRITE)?;
                if !exhausted {
                    return Ok(Fed::More);
                }
                if !receipt.complete {
                    return Ok(Fed::Degraded);
                }
            }
            None if root.feed_degraded()? => return Ok(Fed::Degraded),
            None => {}
        }
        let scope = RecordFeedScope {
            project: spec.project.clone(),
            root: spec.root.clone(),
            epoch,
        };
        Ok(if host.records().mark_current(scope, ticket)? {
            Fed::Current
        } else {
            Fed::Waiting
        })
    })();
    close_read(result, snapshot.close())
}

/// Whether the writer is busy with a rebuild, which can outlast every feed retry.
pub(super) fn rebuilding(root: &Root) -> bool {
    root.summary()
        .is_ok_and(|summary| matches!(summary.state, IndexState::ColdIndexing { .. }))
}

/// A captured tool path inside this worktree, if it names an indexable file
/// that exists there now. Parent references and private paths never count.
fn tool_path(root: &Root, path: &ObservedPath) -> Result<Option<RelativePath>> {
    let spelling = Path::new(&path.spelling);
    if spelling
        .components()
        .any(|p| matches!(p, Component::ParentDir))
    {
        return Ok(None);
    }
    let absolute = if spelling.is_absolute() {
        spelling.to_path_buf()
    } else {
        let Some(cwd) = path.cwd.as_deref().map(Path::new).filter(|cwd| {
            cwd.is_absolute() && !cwd.components().any(|p| matches!(p, Component::ParentDir))
        }) else {
            return Ok(None);
        };
        cwd.join(spelling)
    };
    let Ok(relative) = absolute.strip_prefix(&root.spec().source) else {
        return Ok(None);
    };
    let Some(relative) = relative.to_str() else {
        return Ok(None);
    };
    let relative = relative.replace(std::path::MAIN_SEPARATOR, "/");
    if crate::service::classify(&relative) != crate::service::Reported::Source
        || !root.has_file(&relative)?
    {
        return Ok(None);
    }
    Ok(RelativePath::new(relative).ok())
}
