//! Which worktree belongs to a temporary agent, from its committed
//! registration, and the Atlas root its own questions are about.
use crate::atlas_runtime::read_port::AtlasOwnerPort;
use se_core::project_row::{self, ProjectRow};
use se_repository::managed_worktree::ManagedWorktree;
use se_store::{Actor, Admission, DelegateWorktree, EventBody, Snapshot};
use se_types::{AgentId, ProjectId, Result, code::RootId};

/// The worktree in `agent`'s original registration, beside the project root
/// whose repository it is linked to; `None` for an agent without one.
pub fn recorded<S: Snapshot>(
    read: &mut S,
    project: &ProjectId,
    agent: &AgentId,
) -> Result<Option<(DelegateWorktree, ManagedWorktree)>> {
    let record = se_core::scope::require_present(
        read.principal(Actor::Agent(agent.clone()))
            .map_err(|cause| se_core::store_error::store_error(&cause))?,
        "delegated worker",
        se_core::scope::COMMITTED_READ_RECOVERY,
    )?;
    let EventBody::PrincipalRegistered {
        ephemeral: Some(spec),
        ..
    } = record
        .original
        .map_or(record.current.body, |first| first.body)
    else {
        return Ok(None);
    };
    let Some(worktree) = spec.worktree else {
        return Ok(None);
    };
    let root = match project_row::current(read, project.clone(), "delegation project")? {
        ProjectRow::Repository { roots, .. } => roots.into_iter().next(),
        ProjectRow::CoordinationHome { .. } | ProjectRow::Removed { .. } => None,
    }
    .ok_or_else(|| se_core::scope::missing_project_root("delegation project"))?
    .path;
    let managed = ManagedWorktree {
        root: root.to_local()?,
        path: worktree.path.to_local()?,
        branch: worktree.branch.clone(),
        base: worktree.base_sha.clone(),
    };
    Ok(Some((worktree, managed)))
}

/// The agent an admission speaks for, if any.
pub(crate) fn agent(admission: &Admission) -> Option<&AgentId> {
    match &admission.actor {
        Actor::Agent(agent) => Some(agent),
        Actor::Human(_) | Actor::Guest | Actor::Remote(_) | Actor::Chief(_) => None,
    }
}

/// The root an unspecified query by `agent` means: its own worktree, indexed
/// on the spot when it is not yet, or `None` for the project's saved root. A
/// recorded worktree that cannot be read is an error, never the saved root.
pub(crate) fn own_root<S: Snapshot>(
    owner: &AtlasOwnerPort,
    read: &mut S,
    project: &ProjectId,
    agent: Option<&AgentId>,
) -> Result<Option<RootId>> {
    let Some(agent) = agent else {
        return Ok(None);
    };
    let Some((_, worktree)) = recorded(read, project, agent)? else {
        return Ok(None);
    };
    owner.observe_worktree(project, agent, &worktree).map(Some)
}
