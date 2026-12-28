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
    /// Optimistic-concurrency precondition from `AgentStop::expected_session_id`.
    pub expected_session_id: Option<SessionId>,
    /// Conditional idle-only precondition from `AgentStop::if_idle`.
    pub if_idle: bool,
}

/// Refusal returned when `agent.stop`'s `expected_session_id` does not match.
pub fn expected_session_conflict(reason: &str, current: Option<SessionId>) -> SeError {
    let reason_text = match &current {
        Some(session) => format!("{reason} (current session: {session})"),
        None => reason.into(),
    };
    SeError::new(se_types::Detail::StateConflict(
        se_types::details::StateConflict {
            subject: "agent.stop".into(),
            reason: reason_text,
            next_step:
                "Inspect the agent with `agent.list` or `agent.show` to read its current session ID before stopping."
                    .into(),
            stop_conflict: Some(Box::new(se_types::StopConflict {
                reason: se_types::StopConflictReason::AnotherSession,
                session_id: current,
            })),
        },
    ))
    .with_committed(se_types::ErrorCommitted::No)
}

/// Refusal returned when `agent.stop` with `if_idle: true` finds the target at
/// work or cannot prove its live activity is idle.
pub fn stop_at_work_conflict(current: Option<SessionId>, cause: &str) -> SeError {
    let reason = match &current {
        Some(session) => format!("session {session} is at work: {cause}"),
        None => format!("the agent is at work: {cause}"),
    };
    SeError::new(se_types::Detail::StateConflict(
        se_types::details::StateConflict {
            subject: "agent.stop".into(),
            reason,
            next_step:
                "Wait until the session is idle and retry, or omit --if-idle to stop it now."
                    .into(),
            stop_conflict: Some(Box::new(se_types::StopConflict {
                reason: se_types::StopConflictReason::AtWork,
                session_id: current,
            })),
        },
    ))
    .with_committed(se_types::ErrorCommitted::No)
}

/// Classify the session or process lifecycle fact carried by an `EventBody`
/// without catch-all wildcards so new lifecycle variants force compile-time review.
pub enum StopEventFact<'a> {
    LiveSession {
        session: &'a SessionId,
        external: bool,
    },
    EndedSession(&'a SessionId),
    Process {
        identity: &'a se_store::ProcessIdentityRecord,
        state: se_store::ProcessState,
    },
    Other,
}

/// Exhaustively extract stop-relevant session or process facts from an `EventBody`.
pub fn classify_stop_event<T>(body: &EventBody<T>) -> StopEventFact<'_> {
    match body {
        EventBody::SessionPrepared {
            session, surface, ..
        } => StopEventFact::LiveSession {
            session,
            external: *surface == Some(se_store::SessionSurface::External),
        },
        EventBody::SessionActivated { session, .. } => StopEventFact::LiveSession {
            session,
            external: false,
        },
        EventBody::SessionEnded { session, .. } | EventBody::SessionRevoked { session, .. } => {
            StopEventFact::EndedSession(session)
        }
        EventBody::ProcessRegistered { identity, initial } => StopEventFact::Process {
            identity,
            state: *initial,
        },
        EventBody::ProcessTransition { identity, to, .. } => StopEventFact::Process {
            identity,
            state: *to,
        },
        EventBody::Recorded(_)
        | EventBody::ChannelRecorded { .. }
        | EventBody::RemoteSecurity { .. }
        | EventBody::RemoteMessageAttributed { .. }
        | EventBody::RemoteLaunchAttributed { .. }
        | EventBody::RemoteDelegateAttributed { .. }
        | EventBody::RemoteMailboxRecorded { .. }
        | EventBody::ProjectCaptainChanged { .. }
        | EventBody::CaptainMessageRouted { .. }
        | EventBody::CoordinationHomeCreated { .. }
        | EventBody::ChiefDesignated { .. }
        | EventBody::ProjectAttached { .. }
        | EventBody::ProjectAttachmentRevoked { .. }
        | EventBody::ChiefDirectiveRouted { .. }
        | EventBody::AssignmentOpened { .. }
        | EventBody::AssignmentTransitioned { .. }
        | EventBody::ProjectRegistered { .. }
        | EventBody::ProjectUpdated { .. }
        | EventBody::ProjectMoved { .. }
        | EventBody::ProjectRemoved { .. }
        | EventBody::PrincipalRegistered { .. }
        | EventBody::PrincipalRenamed { .. }
        | EventBody::PrincipalRoleUpdated { .. }
        | EventBody::AgentRetired { .. }
        | EventBody::AliasImported { .. }
        | EventBody::ProfileSaved { .. }
        | EventBody::GrantRecorded { .. }
        | EventBody::CredentialIssued { .. }
        | EventBody::CredentialActivated { .. }
        | EventBody::CredentialRotated { .. }
        | EventBody::CredentialRevoked { .. }
        | EventBody::MessageSent { .. }
        | EventBody::WorkMessageSent { .. }
        | EventBody::MessageDelivered { .. }
        | EventBody::MessageRead { .. }
        | EventBody::MessageDismissed { .. }
        | EventBody::MessageSuperseded { .. }
        | EventBody::DecisionProposed { .. }
        | EventBody::DecisionRatified { .. }
        | EventBody::DecisionRejected { .. }
        | EventBody::DecisionRetracted { .. }
        | EventBody::DecisionSuperseded { .. }
        | EventBody::SessionTurn { .. }
        | EventBody::SessionTurnPublished { .. }
        | EventBody::CaptureSource { .. }
        | EventBody::CaptureProgress { .. }
        | EventBody::CaptureVerified { .. }
        | EventBody::CaptureFailed { .. }
        | EventBody::CaptureSuppressed { .. }
        | EventBody::WorkingStateSet { .. }
        | EventBody::CursorRecorded { .. }
        | EventBody::CursorAcknowledged { .. }
        | EventBody::EffectRequested { .. }
        | EventBody::EffectOffered { .. }
        | EventBody::EffectSettled { .. }
        | EventBody::IntegrationRecorded { .. }
        | EventBody::RuntimeOwnerEstablished { .. }
        | EventBody::RuntimeHandoverRecorded { .. }
        | EventBody::BackupRecorded { .. }
        | EventBody::ImportStarted { .. }
        | EventBody::ImportProgress { .. }
        | EventBody::ImportFinished { .. }
        | EventBody::ImportUnreadable { .. }
        | EventBody::LegacyRetained { .. }
        | EventBody::TurnErased { .. }
        | EventBody::MessageErased { .. }
        | EventBody::ErasureRequested { .. }
        | EventBody::ErasureCompleted { .. }
        | EventBody::RecoveryRecorded { .. } => StopEventFact::Other,
    }
}

/// Extract a live session ID from a control snapshot, if one is recorded.
pub fn live_session_id(control: &ControlTarget) -> Option<SessionId> {
    control
        .sessions
        .iter()
        .find_map(|head| match classify_stop_event(&head.current.body) {
            StopEventFact::LiveSession { session, .. } => Some(session.clone()),
            StopEventFact::EndedSession(_)
            | StopEventFact::Process { .. }
            | StopEventFact::Other => None,
        })
        .or_else(|| {
            control.processes.iter().find_map(|head| {
                match classify_stop_event(&head.current.body) {
                    StopEventFact::Process { identity, .. } => identity.session.clone(),
                    StopEventFact::LiveSession { .. }
                    | StopEventFact::EndedSession(_)
                    | StopEventFact::Other => None,
                }
            })
        })
}

/// Verify `expected` matches the target agent's live work, or its latest ended
/// session when nothing is live. Refuses with `StateConflict` on any mismatch.
pub fn check_expected_session(expected: &SessionId, control: &ControlTarget) -> Result<()> {
    if !control.sessions.is_empty() || !control.processes.is_empty() {
        let mut mismatch = false;
        let mut foreign_id = None;
        for head in &control.sessions {
            match classify_stop_event(&head.current.body) {
                StopEventFact::LiveSession { session, .. } => {
                    if session != expected {
                        mismatch = true;
                        foreign_id.get_or_insert_with(|| session.clone());
                    }
                }
                StopEventFact::EndedSession(_)
                | StopEventFact::Process { .. }
                | StopEventFact::Other => mismatch = true,
            }
        }
        for head in &control.processes {
            match classify_stop_event(&head.current.body) {
                StopEventFact::Process { identity, .. } => {
                    if identity.session.as_ref() != Some(expected) {
                        mismatch = true;
                        if foreign_id.is_none() {
                            foreign_id = identity.session.clone();
                        }
                    }
                }
                StopEventFact::LiveSession { .. }
                | StopEventFact::EndedSession(_)
                | StopEventFact::Other => mismatch = true,
            }
        }
        if mismatch {
            return Err(expected_session_conflict(
                "the agent is running a different session than expected_session_id",
                foreign_id,
            ));
        }
        return Ok(());
    }
    match &control.latest_session {
        se_types::Read::Present { value } => {
            let actual = match classify_stop_event(&value.current.body) {
                StopEventFact::LiveSession { session, .. }
                | StopEventFact::EndedSession(session) => Some(session.clone()),
                StopEventFact::Process { .. } | StopEventFact::Other => None,
            };
            if actual.as_ref() != Some(expected) {
                return Err(expected_session_conflict(
                    "the agent's latest session differs from expected_session_id",
                    actual,
                ));
            }
            Ok(())
        }
        se_types::Read::Absent { .. } => Err(expected_session_conflict(
            "the agent has no recorded session matching expected_session_id",
            None,
        )),
        se_types::Read::Unknown { what } => {
            Err(scope::unreadable("stop session precondition", what))
        }
        se_types::Read::Unreadable { reason, .. } => {
            Err(scope::unreadable("stop session precondition", reason))
        }
    }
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
                    stop_conflict: None,
                },
            ))
            .with_committed(se_types::ErrorCommitted::No));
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
                        stop_conflict: None,
                    },
                ))
                .with_committed(se_types::ErrorCommitted::No)),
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
pub(crate) fn page_budget(
    after: Option<se_types::Cursor>,
    subject: &str,
    deadline: Duration,
) -> Result<ReadBudget> {
    Ok(ReadBudget {
        page: PageRequest {
            after,
            limit: NonZeroU32::new(100)
                .ok_or_else(|| SeError::invalid(subject, "positive limit"))?,
            max_bytes: NonZeroU32::new(1024 * 1024)
                .ok_or_else(|| SeError::invalid(subject, "positive bytes"))?,
        },
        deadline,
    })
}
pub(crate) fn budget(after: Option<se_types::Cursor>) -> Result<ReadBudget> {
    page_budget(after, "control page", Duration::from_millis(250))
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
    crate::project_row::each_project(cx.read, "project control inventory", budget, |record| {
        result.push(project_name(&record.current.body)?);
        Ok(())
    })?;
    Ok(result)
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
                }
                | EventBody::PrincipalRoleUpdated {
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
        EventBody::PrincipalRegistered { name, .. }
        | EventBody::PrincipalRenamed { name, .. }
        | EventBody::PrincipalRoleUpdated { name, .. } => name.clone(),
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
        expected_session_id: None,
        if_idle: false,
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
        let mut target = control(project, agent, cx)?;
        target.expected_session_id = input.expected_session_id.clone();
        target.if_idle = input.if_idle;
        vec![target]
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
