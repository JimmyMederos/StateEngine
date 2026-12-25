//! Resolve local watch selections before forwarding exact targets to the host.
use se_core::{
    ops::{AnyOp, ClientWatchCall},
    scope,
    store_error::store_error,
};
use se_store::{Actor, Admission, EventBody, Scope, Snapshot};
use se_types::{
    ProjectId, Read, Result, SeError,
    remote::{REMOTE_MAX_TARGETS, RemoteTarget},
};

/// Exact pairs retain the machine-wide CLI path. A legacy project spelling
/// can also be a friendly name, so check for its exact registration first.
pub(super) fn prepare(
    op: &mut AnyOp,
    admission: &Admission,
    snapshot: &mut impl Snapshot,
) -> Result<()> {
    let meta = op.meta();
    let AnyOp::ClientWatch(input) = op else {
        return Ok(());
    };
    se_core::admission::authorize(meta, admission)?;
    let mut targets = Vec::new();
    for selector in &input.target_selectors {
        let Ok(target) = se_cli_spec::parse_remote_target(selector) else {
            return Ok(());
        };
        if !target.project.as_str().starts_with(ProjectId::PREFIX) {
            let project = snapshot
                .project(target.project.clone())
                .map_err(|e| store_error(&e))?;
            if matches!(project, Read::Absent { .. }) {
                return Ok(());
            }
            scope::require_present(
                project,
                "watch target project",
                "Restore access to the project registry.",
            )?;
        }
        targets.push(target);
    }
    if !targets.is_empty() {
        input.request.targets = targets;
        input.target_selectors.clear();
    }
    Ok(())
}

pub(super) fn resolve(
    input: &mut ClientWatchCall,
    admission: &Admission,
    snapshot: &mut impl Snapshot,
) -> Result<()> {
    if input.request.targets.is_empty() && input.target_selectors.is_empty() {
        let saved = saved_targets(snapshot, &scope::project(admission)?)?;
        // A retired agent leaves the saved set, so a follow page ends its cursor.
        input
            .request
            .cursors
            .retain(|cursor| saved.contains(&cursor.target));
        input.request.targets = saved;
    }
    if !input.target_selectors.is_empty() {
        let project = scope::project(admission)?;
        for selector in std::mem::take(&mut input.target_selectors) {
            let agent_selector = match selector.split_once('/') {
                Some((prefix, agent)) => {
                    check_project(snapshot, &project, prefix)?;
                    agent
                }
                None => &selector,
            };
            if agent_selector.is_empty() || agent_selector.contains('/') {
                return Err(SeError::invalid(
                    "watch target",
                    "an agent name or project/agent pair",
                ));
            }
            let Actor::Agent(agent) = scope::actor_selector(snapshot, agent_selector)? else {
                return Err(SeError::invalid(
                    "watch target",
                    "a saved agent in the selected project",
                ));
            };
            input.request.targets.push(RemoteTarget {
                project: project.clone(),
                agent,
            });
        }
    }
    if let Scope::Project(project) = &admission.scope
        && input
            .request
            .targets
            .iter()
            .any(|target| &target.project != project)
    {
        return Err(SeError::invalid(
            "watch target",
            "a saved agent in the selected project",
        ));
    }
    input.request.validate_local()
}

fn check_project(snapshot: &mut impl Snapshot, project: &ProjectId, selector: &str) -> Result<()> {
    if selector == project.as_str() {
        return Ok(());
    }
    let row = scope::require_present(
        snapshot
            .project(project.clone())
            .map_err(|e| store_error(&e))?,
        "watch target project",
        "Select a registered project with --project.",
    )?;
    if super::select::active_project(&row.current.body).is_some_and(|(_, name, _)| name == selector)
    {
        return Ok(());
    }
    Err(SeError::invalid(
        "watch target",
        "a project name or ID matching the selected project",
    ))
}

fn saved_targets(snapshot: &mut impl Snapshot, project: &ProjectId) -> Result<Vec<RemoteTarget>> {
    let mut targets = Vec::new();
    let mut after = None;
    loop {
        let page = snapshot
            .active_principals(super::select::budget(after)?)
            .map_err(|e| store_error(&e))?;
        for row in page.items() {
            let principal = match &row.current.body {
                EventBody::PrincipalRegistered { principal, .. }
                | EventBody::PrincipalRenamed { principal, .. }
                | EventBody::PrincipalRoleUpdated { principal, .. } => principal,
                _ => {
                    return Err(scope::unreadable(
                        "watch targets",
                        "unexpected principal metadata",
                    ));
                }
            };
            if let Actor::Agent(agent) = principal {
                targets.push(RemoteTarget {
                    project: project.clone(),
                    agent: agent.clone(),
                });
            }
        }
        if targets.len() > REMOTE_MAX_TARGETS {
            return Err(SeError::invalid(
                "watch target",
                "use --target to select up to 64 agents from this project",
            ));
        }
        if let Some(next) = page.next() {
            after = Some(next.clone());
        } else if !page.window().complete() {
            return Err(scope::unreadable(
                "watch targets",
                "the saved agent inventory is incomplete",
            ));
        } else {
            break;
        }
    }
    if targets.is_empty() {
        return Err(SeError::invalid(
            "watch target",
            "the selected project has no saved agents; add one with se agent add",
        ));
    }
    Ok(targets)
}
