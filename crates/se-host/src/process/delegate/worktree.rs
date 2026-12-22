//! The Git worktree of one temporary agent. Its folder, branch and base commit
//! are committed with the agent before anything is made on disk, so a launch,
//! a cancel, an expiry and a restarted host all find the same one. Git work is
//! blocking and runs on the bounded pool.
use super::super::*;
use crate::client::lease::Deadline;
use se_core::{
    ops::delegate::{
        DelegateStartPlan, DelegateWorktreeReport, WorktreeChanges, WorktreeFile, WorktreeOutcome,
    },
    store_error::store_error,
};
use se_repository::managed_worktree::{self as managed, Cleanup, ManagedWorktree, Settled};
use se_store::{Admission, DelegateWorktree, EventBody, ProjectionRecord, Snapshot};
use se_types::{AgentId, ProjectId, Read, Result, SessionId};

/// Managed worktrees live in the data home, never in the user's repository.
const FOLDER: &str = "worktrees";

impl LaunchCoordinator {
    /// Decide a new worker's worktree without making anything. Refusals about
    /// the repository come from here, before the worker exists.
    pub(super) async fn plan_worktree(
        &self,
        plan: &DelegateStartPlan,
        deadline: &Deadline,
    ) -> Result<Option<DelegateWorktree>> {
        if !plan.worktree {
            return Ok(None);
        }
        let (root, home) = (plan.cwd.to_local()?, self.options.home.clone());
        let (project, agent) = (plan.project.id.clone(), plan.agent_id.clone());
        let branch = format!("{}{}", se_store::DELEGATE_BRANCH_PREFIX, plan.name);
        self.on_pool(deadline, move || {
            let home = se_proc::canonicalize_path(&home)
                .map_err(|cause| error("data home for delegate worktrees", cause))?;
            let base_sha = managed::head_commit(&root, &home).map_err(refusal)?;
            Ok(Some(DelegateWorktree {
                path: NativePath::from_local(
                    home.join(FOLDER)
                        .join(project.as_str())
                        .join(agent.as_str()),
                )?,
                branch,
                base_sha,
            }))
        })
        .await
    }

    /// Make the worker's recorded worktree. A retried request finds the one the
    /// first attempt made; it is only ever made for a worker that has not run,
    /// so a finished worker's cleaned-up worktree never comes back.
    pub(super) async fn ready_worktree(
        &self,
        project: &ProjectId,
        agent: &AgentId,
        newly_created: bool,
        deadline: &Deadline,
    ) -> Result<Option<DelegateWorktree>> {
        let Some((recorded, wanted)) = self.recorded_worktree(project, agent, deadline).await?
        else {
            return Ok(None);
        };
        if !newly_created && self.has_ever_run(project, agent, deadline).await? {
            return Ok(Some(recorded));
        }
        let (home, until) = (self.options.home.clone(), deadline.at());
        let atlas = self.atlas.clone();
        let (project, agent) = (project.clone(), agent.clone());
        self.on_pool(deadline, move || {
            let made = !newly_created
                && managed::exists(&wanted).map_err(|cause| error("delegate worktree", cause))?;
            if !made {
                let home = se_proc::canonicalize_path(&home)
                    .map_err(|cause| error("data home for delegate worktrees", cause))?;
                managed::create(&home, &wanted, until).map_err(refusal)?;
            }
            // Indexed before its agent asks. The agent's own first query tries
            // again, so a failure here never stops the launch.
            if atlas.is_installed()
                && let Err(failure) = atlas.observe_worktree(&project, &agent, &wanted)
            {
                diagnostic!(
                    "Atlas has not indexed {agent}'s worktree yet: {}",
                    failure.body
                );
            }
            Ok(())
        })
        .await?;
        Ok(Some(recorded))
    }

    /// Read a stopped worker's worktree and remove it if `cleanup` allows and
    /// nothing changed. An unreadable or unfinished read is part of the answer,
    /// so a worker's result is never withheld because of its worktree.
    pub(in crate::process) async fn settle_worktree(
        &self,
        project: &ProjectId,
        agent: &AgentId,
        cleanup: Cleanup,
        deadline: &Deadline,
    ) -> Result<Option<DelegateWorktreeReport>> {
        let Some((_, recorded)) = self.recorded_worktree(project, agent, deadline).await? else {
            return Ok(None);
        };
        // Leave the caller time to record the outcome.
        let bound = deadline.stage(deadline.remaining()? / 2)?;
        let (target, until) = (recorded.clone(), bound.at());
        let (atlas, project) = (self.atlas.clone(), project.clone());
        let settled = self
            .on_pool(&bound, move || {
                // The worker has stopped, so its index goes first: an open
                // watch or folder handle would keep Windows from removing the
                // worktree. A look that raced the first release is ended by
                // the second, once the folder is gone.
                release_index(&atlas, &project, &target, until);
                let settled = managed::settle(&target, cleanup, until);
                if matches!(settled, Ok(Settled::Cleaned { .. } | Settled::Gone { .. })) {
                    release_index(&atlas, &project, &target, until);
                }
                Ok(settled)
            })
            .await;
        let outcome = match settled {
            Ok(Ok(settled)) => outcome(settled),
            Ok(Err(busy)) => return Err(error("delegate worktree", busy)),
            Err(failure) => WorktreeOutcome::Unreadable {
                reason: format!(
                    "checking it did not finish, and may still be running: {}",
                    failure.body
                ),
            },
        };
        Ok(Some(DelegateWorktreeReport {
            path: recorded.path.display().to_string(),
            branch: recorded.branch,
            base_sha: recorded.base,
            outcome,
        }))
    }

    pub(in crate::process) async fn has_worktree(
        &self,
        project: &ProjectId,
        agent: &AgentId,
        deadline: &Deadline,
    ) -> Result<bool> {
        let recorded = self.recorded_worktree(project, agent, deadline).await?;
        Ok(recorded.is_some())
    }

    async fn has_ever_run(
        &self,
        project: &ProjectId,
        agent: &AgentId,
        deadline: &Deadline,
    ) -> Result<bool> {
        let target = agent.clone();
        self.read_as_owner(project, deadline, move |cx| {
            let control = se_core::scope::require_present(
                cx.read
                    .control_target(target)
                    .map_err(|cause| store_error(&cause))?,
                "delegated worker",
                se_core::scope::COMMITTED_READ_RECOVERY,
            )?;
            Ok(control.retired || newest_session(control.latest_session)?.is_some())
        })
        .await
    }

    /// The worker's newest session as the store has it now, in any state.
    pub(in crate::process) async fn latest_session(
        &self,
        project: &ProjectId,
        agent: &AgentId,
        deadline: &Deadline,
    ) -> Result<Option<SessionId>> {
        let target = agent.clone();
        self.read_as_owner(project, deadline, move |cx| {
            let control = se_core::scope::require_present(
                cx.read
                    .control_target(target)
                    .map_err(|cause| store_error(&cause))?,
                "delegated worker",
                se_core::scope::COMMITTED_READ_RECOVERY,
            )?;
            newest_session(control.latest_session)
        })
        .await
    }

    /// The worktree in the worker's original registration, beside the project
    /// root whose repository it is linked to.
    async fn recorded_worktree(
        &self,
        project: &ProjectId,
        agent: &AgentId,
        deadline: &Deadline,
    ) -> Result<Option<(DelegateWorktree, ManagedWorktree)>> {
        let (project_id, target) = (project.clone(), agent.clone());
        self.read_as_owner(project, deadline, move |cx| {
            se_atlas_host::delegate_worktree::recorded(cx.read, &project_id, &target)
        })
        .await
    }

    async fn read_as_owner<T: Send + 'static>(
        &self,
        project: &ProjectId,
        deadline: &Deadline,
        work: impl FnOnce(&mut se_core::commit::Cx<'_, se_store::SqliteSnapshot>) -> Result<T>
        + Send
        + 'static,
    ) -> Result<T> {
        let admission: Admission = self.owner_project_admission(project);
        self.store.read(admission, deadline, work).await
    }
}

/// Longest a settlement waits for the worktree's index to close.
const INDEX_RELEASE: std::time::Duration = std::time::Duration::from_secs(2);

/// The Atlas owner retries what does not finish here, so a worker's result
/// never waits on its index.
fn release_index(
    atlas: &crate::atlas_runtime::read_port::AtlasOwnerPort,
    project: &ProjectId,
    worktree: &ManagedWorktree,
    until: std::time::Instant,
) {
    let bound = until.min(std::time::Instant::now() + INDEX_RELEASE);
    if let Err(failure) = atlas.release_worktree(project, worktree, bound) {
        diagnostic!(
            "A finished worktree's Atlas index is still closing: {}",
            failure.body
        );
    }
}

/// A session that cannot be read is never taken for no session.
fn newest_session(latest: Read<ProjectionRecord>) -> Result<Option<SessionId>> {
    const SUBJECT: &str = "delegated worker session";
    let head = match latest {
        Read::Absent { .. } => return Ok(None),
        Read::Present { value } => value.current.body,
        Read::Unreadable { source, reason, .. } => {
            return Err(se_core::scope::unreadable(&source, &reason));
        }
        Read::Unknown { what } => return Err(se_core::scope::unreadable(SUBJECT, &what)),
    };
    let (EventBody::SessionPrepared { session, .. }
    | EventBody::SessionActivated { session, .. }
    | EventBody::SessionEnded { session, .. }
    | EventBody::SessionRevoked { session, .. }) = head
    else {
        return Err(se_core::scope::unreadable(
            SUBJECT,
            "its newest record is not a session event",
        ));
    };
    Ok(Some(session))
}

fn refusal(refused: managed::Refusal) -> se_types::SeError {
    se_types::SeError::new(se_types::Detail::RepoInvalid(
        se_types::details::RepoInvalid {
            subject: "delegate worktree".into(),
            reason: refused.reason,
            next_step: refused.next_step.into(),
        },
    ))
}

fn outcome(settled: Settled) -> WorktreeOutcome {
    match settled {
        Settled::Cleaned { note } => WorktreeOutcome::Cleaned { note },
        Settled::Gone { note } => WorktreeOutcome::Gone { note },
        Settled::Unreadable { reason } => WorktreeOutcome::Unreadable { reason },
        Settled::Kept { witness, reasons } => WorktreeOutcome::Retained {
            reasons,
            changes: WorktreeChanges {
                head_sha: witness.head,
                commits_ahead: witness.commits_ahead,
                staged: witness.staged,
                unstaged: witness.unstaged,
                untracked: witness.untracked,
                ignored: witness.ignored,
                files: witness
                    .files
                    .into_iter()
                    .map(|file| WorktreeFile {
                        path: file.path,
                        change: file.change.into(),
                        added: file.lines.map(|(added, _)| added),
                        removed: file.lines.map(|(_, removed)| removed),
                    })
                    .collect(),
                more_files: witness.more_files,
            },
        },
    }
}
