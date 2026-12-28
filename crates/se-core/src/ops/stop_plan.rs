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
}

/// Ordinary stop cannot choose among several unreleased lifecycles.
pub fn single_lifecycle(control: &ControlTarget) -> bool {
    control.processes.len() <= 1
}

/// Actions selectable against this exact session in the admitted snapshot.
/// A forced takeover may cover several lifecycles. Stop is narrower.
pub fn recovery_actions(
    control: &ControlTarget,
    session: &SessionId,
    now_us: i64,
) -> Vec<super::RecoveryNextAction> {
    use super::{
        RecoveryNextAction,
        agent_launch::{TakeoverGate, takeover_gate},
    };
    let gate = takeover_gate(control);
    match gate {
        // After an ownership release, ordinary launch needs no takeover.
        TakeoverGate::NoWork | TakeoverGate::ExternalSeat => return Vec::new(),
        TakeoverGate::Confirmation | TakeoverGate::RetrySetup => {}
    }
    if !matches!(&control.profile, se_types::Read::Present { value }
        if matches!(value.current.body, EventBody::ProfileSaved { .. }))
    {
        return Vec::new();
    }
    let mut actions = Vec::new();
    if single_lifecycle(control) && check_expected_session(session, control).is_ok() {
        actions.push(RecoveryNextAction::Stop);
    }
    let registration = control
        .principal
        .original
        .as_deref()
        .unwrap_or(&control.principal.current);
    if !control.retired
        && let EventBody::PrincipalRegistered {
            ephemeral,
            created_by,
            ..
        } = &registration.body
        && !process_plan::launch_expired(
            registration,
            ephemeral.as_ref(),
            created_by.as_ref(),
            None,
            now_us,
        )
    {
        actions.push(RecoveryNextAction::ForcedLaunch);
    }
    actions
}

/// Refusal returned when `agent.stop`'s `expected_session_id` does not match.
pub fn expected_session_conflict(reason: &str) -> SeError {
    SeError::new(se_types::Detail::StateConflict(
        se_types::details::StateConflict {
            subject: "agent.stop".into(),
            reason: reason.into(),
            next_step:
                "Inspect the agent with `agent.list` or `agent.show` to read its current session ID before stopping."
                    .into(),
        },
    ))
    .with_committed(se_types::ErrorCommitted::No)
}

/// Verify `expected` matches the target agent's live work, or its latest ended
/// session when nothing is live. Refuses with `StateConflict` on any mismatch.
pub fn check_expected_session(expected: &SessionId, control: &ControlTarget) -> Result<()> {
    if !control.sessions.is_empty() || !control.processes.is_empty() {
        let foreign_session = control
            .sessions
            .iter()
            .any(|head| match &head.current.body {
                EventBody::SessionPrepared { session, .. }
                | EventBody::SessionActivated { session, .. } => session != expected,
                _ => true,
            });
        let foreign_process = control
            .processes
            .iter()
            .any(|head| match &head.current.body {
                EventBody::ProcessRegistered { identity, .. }
                | EventBody::ProcessTransition { identity, .. } => {
                    identity.session.as_ref() != Some(expected)
                }
                _ => true,
            });
        if foreign_session || foreign_process {
            return Err(expected_session_conflict(
                "the agent is running a different session than expected_session_id",
            ));
        }
        return Ok(());
    }
    match &control.latest_session {
        se_types::Read::Present { value } => {
            let matches = matches!(
                &value.current.body,
                EventBody::SessionPrepared { session, .. }
                    | EventBody::SessionActivated { session, .. }
                    | EventBody::SessionEnded { session, .. }
                    | EventBody::SessionRevoked { session, .. }
                    if session == expected
            );
            if !matches {
                return Err(expected_session_conflict(
                    "the agent's latest session differs from expected_session_id",
                ));
            }
            Ok(())
        }
        se_types::Read::Absent { .. } => Err(expected_session_conflict(
            "the agent has no recorded session matching expected_session_id",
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

#[cfg(test)]
mod recovery_tests {
    use super::*;
    use crate::ops::RecoveryNextAction::{ForcedLaunch, Stop};
    use se_store::{
        CommitDurability, Consent, ContainmentFact, Door, EphemeralSpec, EventHeader, Expected,
        LeaseIdentity, LeaseMode, NativeCustody, PermissionProfile, PrincipalKind,
        ProcessIdentityRecord, ProcessState, Profile, Provider, RecordedIdentity, Revision,
        RootIdentityState, SessionHarness, SessionSurface, StorePosition, StoredEvent, StoredText,
        WriterMode,
    };
    use se_types::{EventId, HumanId, Read, StoreId};
    const EPOCH: u64 = 1_700_000_000_000;
    const CREATED: i64 = 1_700_000_000_000_000;

    fn record(n: u8, body: EventBody<StoredText>) -> Result<ProjectionRecord> {
        let origin = StoreId::from_parts(EPOCH, [1; 10])?;
        let revision = Revision {
            value: std::num::NonZeroU64::MIN,
        };
        let position = StorePosition::new_internal(origin.clone(), 1, u64::from(n))
            .map_err(|error| store_error(&error))?;
        let writer = WriterMode::from_lease(&LeaseIdentity {
            store: Some(origin.clone()),
            generation: 1,
            mode: LeaseMode::Host,
        });
        let current = StoredEvent {
            header: EventHeader {
                event: EventId::from_parts(EPOCH, [n; 10])?,
                scope: Scope::Project(ProjectId::from_parts(EPOCH, [3; 10])?),
                actor: Actor::Human(HumanId::from_parts(EPOCH, [4; 10])?),
                session: None,
                origin,
                door: Door::Host,
                occurred_at_us: CREATED,
                cause: None,
                supersedes: None,
            },
            revision,
            position,
            recorded_at_us: CREATED,
            recorded_incarnation: 1,
            writer,
            durability: CommitDurability::Full,
            body,
            erased_fields: Vec::new(),
        };
        Ok(ProjectionRecord {
            revision,
            original: None,
            current,
        })
    }

    fn target(surface: SessionSurface) -> Result<(ControlTarget, SessionId)> {
        let agent = AgentId::from_parts(EPOCH, [2; 10])?;
        let session = SessionId::from_parts(EPOCH, [5; 10])?;
        let principal = record(
            1,
            EventBody::PrincipalRegistered {
                principal: Actor::Agent(agent.clone()),
                kind: PrincipalKind::Agent,
                owner: HumanId::from_parts(EPOCH, [4; 10])?,
                created_by: None,
                name: "helper".into(),
                role: String::new(),
                ephemeral: None,
                expected: Expected::Absent,
            },
        )?;
        let profile = record(
            2,
            EventBody::ProfileSaved {
                agent: agent.clone(),
                profile: Profile {
                    provider_settings: Default::default(),
                    provider: Provider::Codex,
                    harness: None,
                    model: None,
                    permission: PermissionProfile::ReadOnly,
                    named_profile: "read-only".into(),
                    effort: None,
                    external: surface == SessionSurface::External,
                },
                expected: Expected::Absent,
            },
        )?;
        let active = record(
            3,
            EventBody::SessionPrepared {
                session: session.clone(),
                agent,
                provider: Provider::Codex,
                harness: SessionHarness::Recorded(None),
                surface: Some(surface),
                native_ref: String::new(),
                consent: Consent::Suppressed,
                generation: 1,
                expected: Expected::Absent,
            },
        )?;
        let control = ControlTarget {
            principal,
            profile: Read::Present { value: profile },
            sessions: vec![active.clone()],
            processes: Vec::new(),
            latest_session: Read::Present {
                value: active.clone(),
            },
            resume_session: Read::Present { value: active },
            latest_process: Read::Absent {
                checked: "no active process".into(),
            },
            retired: false,
        };
        Ok((control, session))
    }

    #[test]
    fn release_and_external_seat_offer_neither_action() -> Result<()> {
        let (mut control, session) = target(SessionSurface::Headless)?;
        control.sessions.clear();
        control.latest_session = Read::Present {
            value: record(
                4,
                EventBody::SessionEnded {
                    session: session.clone(),
                    expected: Expected::Revision(Revision {
                        value: std::num::NonZeroU64::MIN,
                    }),
                    reason: StoredText::Present("ownership released".into()),
                    final_turn: None,
                    final_cursor: None,
                },
            )?,
        };
        assert!(check_expected_session(&session, &control).is_ok());
        assert!(recovery_actions(&control, &session, CREATED).is_empty());
        let (external, session) = target(SessionSurface::External)?;
        assert!(recovery_actions(&external, &session, CREATED).is_empty());
        Ok(())
    }

    #[test]
    fn retirement_and_expiry_block_only_replacement() -> Result<()> {
        let (mut control, session) = target(SessionSurface::Headless)?;
        control.retired = true;
        assert_eq!(recovery_actions(&control, &session, CREATED), [Stop]);
        control.retired = false;
        if let EventBody::PrincipalRegistered { ephemeral, .. } =
            &mut control.principal.current.body
        {
            *ephemeral = Some(EphemeralSpec {
                one_shot: false,
                ttl_seconds: 60,
                idle_ttl: false,
                worktree: None,
            });
        }
        let expiration = CREATED + 60_000_000;
        assert_eq!(
            recovery_actions(&control, &session, expiration - 1),
            [Stop, ForcedLaunch]
        );
        assert_eq!(recovery_actions(&control, &session, expiration), [Stop]);
        control.profile = Read::Absent {
            checked: "missing profile".into(),
        };
        assert!(recovery_actions(&control, &session, CREATED).is_empty());
        Ok(())
    }

    #[test]
    fn multiple_lifecycles_and_a_different_session_preclude_scoped_stop() -> Result<()> {
        let (mut control, session) = target(SessionSurface::Headless)?;
        let other = SessionId::from_parts(EPOCH, [6; 10])?;
        assert_eq!(recovery_actions(&control, &other, CREATED), [ForcedLaunch]);
        for n in [4, 5] {
            let identity = ProcessIdentityRecord {
                record: LifecycleId::from_parts(EPOCH, [n; 10])?,
                principal: Actor::Agent(AgentId::from_parts(EPOCH, [2; 10])?),
                session: Some(session.clone()),
                root_identity: RootIdentityState::Unpublished,
                instance: RecordedIdentity::Absent {
                    reason: "unpublished".into(),
                },
                custody: NativeCustody {
                    format_version: 1,
                    record: vec![n],
                },
                containment: ContainmentFact::NotLaunched,
            };
            control.processes.push(record(
                n,
                EventBody::ProcessRegistered {
                    identity: Box::new(identity),
                    initial: ProcessState::Starting,
                },
            )?);
        }
        assert!(check_expected_session(&session, &control).is_ok());
        assert_eq!(
            recovery_actions(&control, &session, CREATED),
            [ForcedLaunch]
        );
        Ok(())
    }

    #[test]
    fn chief_uses_the_same_session_gate_and_home_scoped_commands() -> Result<()> {
        let (control, session) = target(SessionSurface::Headless)?;
        let home = std::path::Path::new("test-home");
        for action in recovery_actions(&control, &session, CREATED) {
            let verb = match action {
                Stop => "stop",
                ForcedLaunch => "launch",
            };
            let cmd = crate::ops::AgentCommand::chief(verb, home, None)
                .ok_or_else(|| SeError::invalid("home", "a printable test home"))?;
            assert!(cmd.argv.windows(2).any(|pair| pair == ["chief", verb]));
            assert!(!cmd.argv.iter().any(|arg| arg == "--project"));
        }
        assert_eq!(
            recovery_actions(&control, &session, CREATED),
            [Stop, ForcedLaunch]
        );
        Ok(())
    }
}
