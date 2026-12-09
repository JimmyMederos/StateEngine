//! A core write withdraws only its own project's record-feed claims: another
//! project's worktree stays current instead of reporting a lag that only a
//! write of its own could ever clear. A registry write withdraws every claim.
#![cfg(feature = "listener")]
use se_atlas_host::atlas_runtime::record_fence::{RecordFeedFence, RecordFeedScope};
use se_store::Scope;
use se_types::{ProjectId, SeError, code::CacheEpoch, code::RootId};
use std::sync::Arc;

type Check = Result<(), SeError>;

#[test]
fn a_write_to_one_project_keeps_another_project_current() -> Check {
    let fence = Arc::new(RecordFeedFence::default());
    let a = RecordFeedScope {
        project: ProjectId::from_parts(1, [1; 10])?,
        root: RootId::from_parts(1, [2; 10])?,
        epoch: CacheEpoch::from_parts(1, [3; 10])?,
    };
    let mut b = a.clone();
    b.project = ProjectId::from_parts(1, [4; 10])?;
    let settled = || {
        fence
            .ticket()?
            .ok_or_else(|| SeError::invalid("record fence", "no write in flight"))
    };
    let initial = settled()?;
    assert!(fence.mark_current(a.clone(), initial)?);
    assert!(fence.mark_current(b.clone(), initial)?);

    drop(fence.before_scoped_write(&Scope::Project(a.project.clone()))?);
    let later = settled()?;
    assert!(!fence.is_current(&a, Some(later))?);
    assert!(fence.is_current(&b, Some(later))?);
    assert!(fence.is_current(&b, Some(initial))?);
    assert!(fence.mark_current(a.clone(), later)?);
    // A claim newer than a snapshot never certifies that older snapshot.
    assert!(!fence.is_current(&a, Some(initial))?);
    assert!(fence.is_current(&a, Some(later))?);

    drop(fence.before_scoped_write(&Scope::Registry)?);
    let after_registry = settled()?;
    assert!(!fence.is_current(&a, Some(after_registry))?);
    assert!(!fence.is_current(&b, Some(after_registry))?);
    Ok(())
}
