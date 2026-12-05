//! Finite owner/self/creator stop selection. Cross-project owner work returns
//! only registered project references; the host opens each admitted project
//! snapshot separately, never promotes an agent to an owner.
use super::{AgentStop, agent_stop::StopTarget, inputs::Validate, process_plan};
use crate::{commit::Cx, scope, store_error::store_error};
use se_store::{Actor, ControlTarget, EventBody, ProjectionRecord, ReadBudget, Scope, Snapshot};
use se_types::{AgentId, LifecycleId, Named, PageRequest, ProjectId, Result, SeError, SessionId};
use std::{num::NonZeroU32, time::Duration};
#[derive(Clone)]
pub struct ControlAgent {
    pub target: StopTarget,
    pub control: ControlTarget,
    /// A stop scoped to one recorded lifecycle; other live work refuses.
    pub expected: Option<ExpectedLifecycle>,
}
/// One recorded lifecycle. A stop scoped to it never touches later or other work.
#[derive(Clone, Debug)]
pub struct ExpectedLifecycle {
    pub session: SessionId,
    pub lifecycle: LifecycleId,
}
impl ExpectedLifecycle {
    /// Refuse when any live session or unreleased process is not this launch.
    pub fn check(&self, control: &ControlTarget) -> Result<()> {
        let foreign_session = control
            .sessions
            .iter()
            .any(|head| match &head.current.body {
                EventBody::SessionPrepared { session, .. }
                | EventBody::SessionActivated { session, .. } => session != &self.session,
                _ => true,
            });
        let foreign_process = control
            .processes
            .iter()
            .any(|head| match &head.current.body {
                EventBody::ProcessRegistered { identity, .. }
                | EventBody::ProcessTransition { identity, .. } => {
                    identity.record != self.lifecycle
                        || identity.session.as_ref() != Some(&self.session)
                }
                _ => true,
            });
        if foreign_session || foreign_process {
            return Err(SeError::new(se_types::Detail::StateConflict(
                se_types::details::StateConflict {
                    subject: "scoped stop".into(),
                    reason: "the agent now runs work outside the lifecycle this stop may end"
                        .into(),
                    next_step:
                        "Ask the Owner of that machine to run se stop AGENT in a terminal there."
                            .into(),
                },
            )));
        }
        Ok(())
    }
    /// A superseded lifecycle counts as stopped only with its own exit record;
    /// released ownership or an unproved stop may leave its processes running.
    pub fn exited(&self, head: &se_types::Read<ProjectionRecord>) -> Result<()> {
        match head {
            se_types::Read::Present { value } => match &value.current.body {
                EventBody::ProcessTransition { identity, to, .. }
                    if identity.record == self.lifecycle && *to == se_store::ProcessState::Exited =>
                {
                    Ok(())
                }
                _ => Err(SeError::new(se_types::Detail::StateConflict(
                    se_types::details::StateConflict {
                        subject: "scoped stop".into(),
                        reason: "the recorded lifecycle has no exit record, and newer work now runs on this agent".into(),
                        next_step: "Ask the Owner of that machine to run se stop AGENT in a terminal there and check its processes.".into(),
                    },
                ))),
            },
            se_types::Read::Absent { checked } => {
                Err(scope::unreadable("recorded lifecycle", checked))
            }
            se_types::Read::Unknown { what } => Err(scope::unreadable("recorded lifecycle", what)),
            se_types::Read::Unreadable { reason, .. } => {
                Err(scope::unreadable("recorded lifecycle", reason))
            }
        }
    }
    /// Nothing live and a newer lifecycle or session recorded: this lifecycle
    /// already ended, and the newer work belongs to someone else.
    pub fn superseded(&self, control: &ControlTarget) -> bool {
        let newer_process = matches!(&control.latest_process, se_types::Read::Present { value }
            if !matches!(&value.current.body,
                EventBody::ProcessRegistered { identity, .. }
                | EventBody::ProcessTransition { identity, .. }
                    if identity.record == self.lifecycle));
        let newer_session = matches!(&control.latest_session, se_types::Read::Present { value }
            if !matches!(&value.current.body,
                EventBody::SessionPrepared { session, .. }
                | EventBody::SessionActivated { session, .. }
                | EventBody::SessionEnded { session, .. }
                | EventBody::SessionRevoked { session, .. }
                    if session == &self.session));
        control.sessions.is_empty()
            && control.processes.is_empty()
            && (newer_process || newer_session)
    }
}
#[derive(Clone)]
pub struct StopPlan {
    pub input: AgentStop,
    pub projects: Vec<Named<ProjectId>>,
    pub targets: Vec<ControlAgent>,
}
pub(crate) fn budget(after: Option<se_types::Cursor>) -> Result<ReadBudget> {
    Ok(ReadBudget {
        page: PageRequest {
            after,
            limit: NonZeroU32::new(100)
                .ok_or_else(|| SeError::invalid("control page", "positive limit"))?,
            max_bytes: NonZeroU32::new(1024 * 1024)
                .ok_or_else(|| SeError::invalid("control page", "positive bytes"))?,
        },
        deadline: Duration::from_millis(250),
    })
}
pub fn projects<R: Snapshot>(cx: &mut Cx<'_, R>) -> Result<Vec<Named<ProjectId>>> {
    if let Scope::Project(id) = &cx.admission.scope {
        let project = scope::require_present(
            cx.read.project(id.clone()).map_err(|e| store_error(&e))?,
            "stop project",
            "Select an initialized project.",
        )?;
        if let Some((id, name)) = crate::chief::home_named(&project) {
            return Ok(vec![Named { id, name }]);
        }
        return Ok(vec![project_name(&project.current.body)?]);
    }
    if !matches!(cx.admission.actor, Actor::Human(_)) {
        return Err(SeError::invalid(
            "all-project control",
            "the verified owner",
        ));
    }
    let mut result = Vec::new();
    let mut after = None;
    for _ in 0..64 {
        let page = cx
            .read
            .projects(budget(after)?)
            .map_err(|e| store_error(&e))?;
        result.extend(
            page.items()
                .iter()
                .map(|record| project_name(&record.current.body))
                .collect::<Result<Vec<_>>>()?,
        );
        if let Some(next) = page.next() {
            after = Some(next.clone());
            continue;
        }
        if !page.window().complete() {
            return Err(scope::unreadable(
                "project control inventory",
                "finite window is incomplete",
            ));
        }
        return Ok(result);
    }
    Err(scope::unreadable(
        "project control inventory",
        "more than 6400 projects; select one project explicitly",
    ))
}
fn project_name(body: &EventBody<se_store::StoredText>) -> Result<Named<ProjectId>> {
    match body {
        EventBody::ProjectRegistered { project, name, .. }
        | EventBody::ProjectUpdated { project, name, .. }
        | EventBody::ProjectMoved { project, name, .. } => Ok(Named {
            id: project.clone(),
            name: name.clone(),
        }),
        _ => Err(scope::unreadable(
            "project control inventory",
            "non-active project metadata",
        )),
    }
}
pub fn agents<R: Snapshot>(
    project: Named<ProjectId>,
    cx: &mut Cx<'_, R>,
) -> Result<Vec<ControlAgent>> {
    let mut targets = Vec::new();
    let mut after = None;
    for _ in 0..64 {
        let page = cx
            .read
            .principals(budget(after)?)
            .map_err(|e| store_error(&e))?;
        for principal in page.items() {
            let agent = match &principal.current.body {
                EventBody::PrincipalRegistered {
                    principal: Actor::Agent(agent),
                    ..
                }
                | EventBody::PrincipalRenamed {
                    principal: Actor::Agent(agent),
                    ..
                } => agent.clone(),
                _ => continue,
            };
            targets.push(control(project.clone(), agent, cx)?);
        }
        if let Some(next) = page.next() {
            after = Some(next.clone());
            continue;
        }
        if !page.window().complete() {
            return Err(scope::unreadable(
                "agent control inventory",
                "finite window is incomplete",
            ));
        }
        return Ok(targets);
    }
    Err(scope::unreadable(
        "agent control inventory",
        "more than 6400 agents; select an exact target",
    ))
}
pub fn control<R: Snapshot>(
    project: Named<ProjectId>,
    agent: AgentId,
    cx: &mut Cx<'_, R>,
) -> Result<ControlAgent> {
    let control = scope::require_present(
        cx.read
            .control_target(agent.clone())
            .map_err(|e| store_error(&e))?,
        "stop target",
        "Choose your own agent, a direct child you are currently allowed to control, or, as the project captain, any saved agent in this project.",
    )?;
    let name = match &control.principal.current.body {
        EventBody::PrincipalRegistered { name, .. } | EventBody::PrincipalRenamed { name, .. } => {
            name.clone()
        }
        _ => return Err(scope::unreadable("stop target", "wrong principal metadata")),
    };
    let profile = scope::require_present(
        control.profile.clone(),
        "stop profile",
        "Restore the target's saved provider profile.",
    )?;
    let provider = match profile.current.body {
        EventBody::ProfileSaved { profile, .. } => profile.provider.into(),
        _ => return Err(scope::unreadable("stop profile", "wrong profile metadata")),
    };
    Ok(ControlAgent {
        target: StopTarget {
            project,
            agent: Named { id: agent, name },
            session_id: None,
            launch_id: None,
            provider,
            process: None,
        },
        control,
        expected: None,
    })
}
pub fn plan<R: Snapshot>(input: AgentStop, cx: &mut Cx<'_, R>) -> Result<StopPlan> {
    input.validate()?;
    if (input.all || input.release) && !matches!(cx.admission.actor, Actor::Human(_)) {
        return Err(SeError::new(se_types::Detail::OwnerRequired(
            se_types::details::OwnerRequired {
                op: "stop --all / --release".into(),
            },
        )));
    }
    let mut projects = projects(cx)?;
    // Stopping every project also stops a running Chief of Staff, whose
    // coordination home no project list includes.
    if input.all && cx.admission.scope == Scope::Registry {
        match cx.read.coordination().map_err(|e| store_error(&e))? {
            se_types::Read::Present { value } => projects.extend(value.home.map(|home| Named {
                id: home.project,
                name: home.name,
            })),
            // No home yet, or a store too old to hold one.
            se_types::Read::Absent { .. } | se_types::Read::Unknown { .. } => (),
            se_types::Read::Unreadable { source, reason, .. } => {
                return Err(scope::unreadable(&source, &reason));
            }
        }
    }
    let targets = if !input.all {
        let project = projects
            .first()
            .filter(|_| projects.len() == 1)
            .ok_or_else(|| SeError::invalid("stop project", "one selected project"))?
            .clone();
        let agent = process_plan::target(
            input.target_agent_id.as_ref(),
            input.owner_agent.as_deref(),
            cx,
        )?;
        vec![control(project, agent, cx)?]
    } else if matches!(cx.admission.scope, Scope::Project(_)) {
        agents(projects[0].clone(), cx)?
    } else {
        Vec::new()
    };
    Ok(StopPlan {
        input,
        projects,
        targets,
    })
}
