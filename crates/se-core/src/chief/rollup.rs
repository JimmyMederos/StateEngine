//! The Chief of Staff's cross-project status: who may read it, and one
//! attached project's facts read through that project's own Chief of Staff
//! admission. The host opens one snapshot per attached project.
use crate::{commit::Cx, scope, store_error::store_error};
use schemars::JsonSchema;
use se_store::{Actor, Admission, ChiefRef, ChiefSnapshot, ChiefTargets, EventBody, Scope};
use se_types::{AgentId, EventId, ProjectId, Read, Result, SessionId};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChiefStatus {}
impl crate::ops::inputs::Validate for ChiefStatus {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ChiefStatusOutput {
    /// Absent until the Owner runs `se chief init`.
    pub chief: Option<super::ChiefAgentView>,
    /// Every attached project, ordered by project ID.
    pub projects: Vec<ChiefProjectStatus>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ChiefProjectStatus {
    pub project: ProjectId,
    /// This project's facts; one unreadable project never hides the others.
    pub status: Read<ChiefProjectFacts>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ChiefProjectFacts {
    pub name: String,
    /// Registered root folders, as local paths.
    pub roots: Vec<String>,
    /// The active captain; absent when the project has none.
    pub captain: Option<ChiefCaptainView>,
    pub open: u64,
    pub working: u64,
    pub blocked: u64,
    /// The oldest blocked, then working, then open assignments.
    pub assignments: Vec<ChiefAssignmentView>,
    /// Open, working and blocked assignments not listed above.
    pub omitted: u64,
    /// Unread mail addressed to the Chief of Staff in this project.
    pub unread: u64,
    pub alerts: Vec<ChiefAlert>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ChiefCaptainView {
    pub id: AgentId,
    pub name: String,
    /// Its active session; absent when the captain is not running.
    pub session: Option<SessionId>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ChiefAssignmentView {
    pub id: EventId,
    /// open, working or blocked.
    pub state: String,
    pub assignee: AgentId,
    pub assignee_name: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChiefAlert {
    /// No active captain is designated.
    NoCaptain,
    /// The captain has no active session.
    CaptainNotRunning,
    /// At least one assignment is blocked.
    BlockedAssignments,
}

/// Who may read the rollup and what it covers: the Owner without a session,
/// or the Chief of Staff in a live session of its home. Absent means the
/// data home has no Chief of Staff yet.
pub fn targets<R: ChiefSnapshot>(cx: &mut Cx<'_, R>) -> Result<Option<ChiefTargets>> {
    let read = cx.read.chief_targets().map_err(|e| {
        if e.code == se_store::StoreErrorCode::ScopeMismatch {
            se_types::SeError::new(se_types::Detail::CapabilityInvalid(
                se_types::details::CapabilityInvalid {
                    subject: "for the Chief of Staff status report".into(),
                    reason: e.cause.clone(),
                    next_step: e.remedy.text.clone(),
                },
            ))
        } else {
            store_error(&e)
        }
    })?;
    match read {
        Read::Present { value } => Ok(Some(value)),
        Read::Absent { .. } => Ok(None),
        Read::Unknown { what } => Err(scope::unreadable("Chief of Staff status", &what)),
        Read::Unreadable { source, reason, .. } => Err(scope::unreadable(&source, &reason)),
    }
}

/// The read-only admission one attached project is read under, minted from
/// the caller's verified admission.
pub fn project_admission(caller: &Admission, chief: &ChiefRef, project: ProjectId) -> Admission {
    Admission {
        scope: Scope::Project(project),
        actor: Actor::Chief(Box::new(chief.clone())),
        session: None,
        generation: caller.generation,
    }
}

/// One attached project's facts, under its own Chief of Staff admission.
pub fn project<R: ChiefSnapshot>(cx: &mut Cx<'_, R>) -> Result<ChiefProjectFacts> {
    let Scope::Project(project) = cx.admission.scope.clone() else {
        return Err(scope::unreadable(
            "Chief of Staff status",
            "a project admission",
        ));
    };
    let record = cx.read.project(project).map_err(|e| store_error(&e))?;
    let record = scope::require_present(
        record,
        "attached project",
        "Ask the Owner to check se chief show.",
    )?;
    let (name, roots) = match record.current.body {
        EventBody::ProjectRegistered { name, roots, .. }
        | EventBody::ProjectUpdated { name, roots, .. } => (
            name,
            roots.into_iter().map(|root| root.path).collect::<Vec<_>>(),
        ),
        EventBody::ProjectMoved { name, to, .. } => (name, vec![to.path]),
        _ => {
            return Err(scope::unreadable(
                "attached project",
                "the project record has no name",
            ));
        }
    };
    let roots = roots
        .iter()
        .map(|root| root.to_local().map(|path| path.display().to_string()))
        .collect::<Result<Vec<_>>>()?;
    let facts = cx.read.chief_rollup().map_err(|e| store_error(&e))?;
    let shown = facts.assignments.len() as u64;
    let total = facts.open + facts.working + facts.blocked;
    let captain = facts.captain.map(|captain| ChiefCaptainView {
        id: captain.agent,
        name: captain.name,
        session: captain.session,
    });
    let mut alerts = Vec::new();
    match &captain {
        None => alerts.push(ChiefAlert::NoCaptain),
        Some(captain) if captain.session.is_none() => alerts.push(ChiefAlert::CaptainNotRunning),
        Some(_) => (),
    }
    if facts.blocked > 0 {
        alerts.push(ChiefAlert::BlockedAssignments);
    }
    Ok(ChiefProjectFacts {
        name,
        roots,
        captain,
        open: facts.open,
        working: facts.working,
        blocked: facts.blocked,
        assignments: facts
            .assignments
            .into_iter()
            .map(|row| ChiefAssignmentView {
                id: row.id,
                state: match row.state {
                    se_store::assignment::AssignmentState::Open => "open",
                    se_store::assignment::AssignmentState::Working => "working",
                    _ => "blocked",
                }
                .into(),
                assignee: row.assignee,
                assignee_name: row.assignee_name,
            })
            .collect(),
        omitted: total.saturating_sub(shown),
        unread: facts.unread_for_chief,
        alerts,
    })
}

/// The rollup, from targets already read and each project's own result.
pub fn output(
    targets: Option<&ChiefTargets>,
    projects: Vec<(ProjectId, Result<ChiefProjectFacts>)>,
) -> ChiefStatusOutput {
    ChiefStatusOutput {
        chief: targets.map(|targets| super::ChiefAgentView {
            id: targets.chief.agent.clone(),
            name: targets.name.clone(),
        }),
        projects: projects
            .into_iter()
            .map(|(project, status)| ChiefProjectStatus {
                project,
                status: match status {
                    Ok(value) => Read::Present { value },
                    Err(error) => Read::Unreadable {
                        source: "attached project".into(),
                        reason: error.body.message(),
                        error: None,
                    },
                },
            })
            .collect(),
    }
}
