//! Confirmation and replacement retain the complete admitted lifecycle selection.
use super::*;
use se_store::{ProcessIdentityRecord, ProjectionRecord};
use se_types::{Detail, Read, SeError, details};

pub(super) fn process_identity(record: &ProjectionRecord) -> Result<&ProcessIdentityRecord> {
    record
        .process_identity()
        .ok_or_else(|| error("takeover selection", "wrong process record kind"))
}

fn sessions(plan: &LaunchPlan) -> Vec<se_types::SessionId> {
    plan.control
        .sessions
        .iter()
        .filter_map(|head| match &head.current.body {
            EventBody::SessionPrepared { session, .. }
            | EventBody::SessionActivated { session, .. } => Some(session.clone()),
            _ => None,
        })
        .collect()
}

/// A live external seat is refused before any confirmation or `--force`
/// path: those stop native and embedded work only, so the remedy is the
/// exact command that revokes the seat.
pub(super) fn live_external_seat_error(plan: &LaunchPlan, home: &std::path::Path) -> SeError {
    use se_core::ops::AgentCommand;
    // The Chief of Staff's home is never a --project choice.
    let chief = plan.workspace == se_core::ops::agent_launch::LaunchWorkspace::CoordinationHome;
    let project = (!chief).then_some(&plan.project.id);
    let next_step = match AgentCommand::external_revoke(&plan.agent.id, home, project) {
        Some(revoke) => format!(
            "Revoke the seat with {}, then launch again.",
            revoke.command
        ),
        None => format!(
            "Revoke it with se external revoke from the owner terminal, then launch again. {}",
            AgentCommand::HOME_UNAVAILABLE
        ),
    };
    SeError::new(Detail::StateConflict(details::StateConflict {
        subject: plan.agent.name.clone(),
        reason: "a live external seat holds this agent, and --force does not end it".into(),
        next_step,
        stop_conflict: None,
    }))
}

fn confirmation(plan: &LaunchPlan, home: &std::path::Path, reason: String) -> Result<SeError> {
    Ok(SeError::new(Detail::LaunchConfirmationRequired(
        details::LaunchConfirmationRequired {
            subject: plan.agent.name.clone(),
            reason,
            lifecycles: plan
                .control
                .processes
                .iter()
                .map(|head| process_identity(head).map(|identity| identity.record.clone()))
                .collect::<Result<Vec<_>>>()?,
            sessions: sessions(plan),
            next_step: next_step(plan, home),
        },
    )))
}

/// The remedy must be runnable as written: it names the exact command for
/// this project, agent and data home, so a script or agent never has to
/// reconstruct it from the inventory. The home is explicit because an
/// unqualified command resolves SE_HOME or the default store, which can be a
/// different home. When the home is not UTF-8 or holds a line break, no
/// command is printed rather than an unqualified one.
fn next_step(plan: &LaunchPlan, home: &std::path::Path) -> String {
    use se_core::ops::AgentCommand;
    // For `se chief launch`/`resume`, the coordination home is implicit rather than `--project`;
    // direct messaging still addresses it via `--project <home_id> msg send <chief_id>`.
    let chief = plan.workspace == se_core::ops::agent_launch::LaunchWorkspace::CoordinationHome;
    let session = match &plan.input.resume {
        Some(se_types::ResumeSelection::Session(session)) => Some(session),
        _ => None,
    };
    let force = if chief {
        let verb = if plan.input.resume.is_some() {
            "resume"
        } else {
            "launch"
        };
        AgentCommand::chief(verb, home, session)
    } else {
        AgentCommand::launch_in_home(&plan.agent.id, home, &plan.project.id, plan.input.fresh())
            .map(|command| match session {
                Some(session) => command.with_resume_session(session),
                None => command,
            })
    };
    let subject = if chief {
        "Chief of Staff"
    } else {
        "This agent"
    };
    let send_hint = match AgentCommand::msg_send_in_home(&plan.agent.id, home, &plan.project.id) {
        Some(cmd) => format!(
            "{subject} may still be running; to message it instead of replacing it, run `{} \"...\"`.",
            cmd.command
        ),
        None => format!("{subject} may still be running; message it instead of replacing it."),
    };
    match force {
        Some(force) => format!(
            "{send_hint} To stop the listed sessions and their managed jobs before starting a replacement instead, rerun with --force: {} --force. An interactive owner terminal asks for confirmation; scripts and agents must supply --force.",
            force.command
        ),
        None => format!(
            "{send_hint} To stop the listed sessions and their managed jobs before starting a replacement instead, rerun with --force from the owner terminal. {}",
            AgentCommand::HOME_UNAVAILABLE
        ),
    }
}

impl LaunchCoordinator {
    pub(super) fn require_force_selection(&self, plan: &LaunchPlan) -> Result<()> {
        let Some(selection) = &plan.input.force_selection else {
            return Ok(());
        };
        let mut expected = selection.lifecycles.clone();
        let mut current = plan
            .control
            .processes
            .iter()
            .map(|head| process_identity(head).map(|identity| identity.record.clone()))
            .collect::<Result<Vec<_>>>()?;
        expected.sort();
        current.sort();
        let mut expected_sessions = selection.sessions.clone();
        let mut current_sessions = sessions(plan);
        expected_sessions.sort();
        current_sessions.sort();
        if expected != current || expected_sessions != current_sessions {
            return Err(confirmation(plan, &self.options.home, "The sessions or managed lifecycles changed after the displayed inventory. No process was stopped; inspect the current selection and confirm again.".into())?);
        }
        Ok(())
    }

    pub(super) async fn confirm_relaunch(
        self: &Arc<Self>,
        plan: &LaunchPlan,
        admission: &Admission,
        deadline: &Deadline,
    ) -> SeError {
        let mut observed = Vec::new();
        for record in &plan.control.processes {
            let identity = match process_identity(record) {
                Ok(identity) => identity,
                Err(failure) => {
                    observed.push(failure.to_string());
                    continue;
                }
            };
            let mut selected = plan.clone();
            selected.control.processes = vec![record.clone()];
            selected.control.latest_process = Read::Present {
                value: record.clone(),
            };
            let jobs = match self
                .inspect_takeover(&selected, admission, deadline, false)
                .await
            {
                Ok(report) => format!(
                    "{} scoped jobs: {}. Scope: {}.",
                    report.jobs_remaining.len(),
                    job_names(&report.jobs_remaining),
                    se_types::terminal::line(report.scope.trim_end_matches('.'))
                ),
                Err(failure) => format!(
                    "job inventory unavailable: {failure}; this is not an empty-job observation."
                ),
            };
            let root = match &identity.instance {
                se_store::RecordedIdentity::Present(root) => format!(
                    "recorded root PID {} / executable {}",
                    root.fields().pid,
                    root.fields()
                        .executable
                        .to_local()
                        .map(|path| se_types::terminal::line(&path.display().to_string())
                            .into_owned())
                        .unwrap_or_else(|failure| format!("unreadable path: {failure}"))
                ),
                se_store::RecordedIdentity::Absent { reason } => {
                    format!("root identity absent: {}", se_types::terminal::line(reason))
                }
                se_store::RecordedIdentity::Unreadable { cause } => {
                    format!(
                        "root identity unreadable: {}",
                        se_types::terminal::line(cause)
                    )
                }
            };
            let session = identity
                .session
                .as_ref()
                .map_or_else(|| "no active session".into(), |id| format!("session {id}"));
            observed.push(format!(
                "Lifecycle {} / {session} / {root}: {jobs}",
                identity.record
            ));
        }
        for session_record in &plan.control.sessions {
            if let Some((session, conversation)) =
                se_core::ops::process_commit::embedded_session(session_record)
            {
                let service = if matches!(
                    session_record.original.as_deref().map(|event| &event.body),
                    Some(EventBody::SessionPrepared {
                        surface: Some(se_store::SessionSurface::Observed),
                        ..
                    })
                ) {
                    "user-owned provider"
                } else {
                    "externally owned Grapt service"
                };
                observed.push(format!("External binding {session}: {service} for conversation {}. --force retires only this engine binding; jobs in that provider are not stopped.", conversation.escape_debug()));
            }
        }
        if observed.is_empty() {
            observed.push("The complete control inventory has active session bindings without an unreleased native lifecycle; their retained cleanup must finish before replacement.".into());
        }
        let summary = observed.join("\n");
        let suffix = if summary.ends_with('.') { "" } else { "." };
        confirmation(
            plan,
            &self.options.home,
            format!(
                "{} active session bindings; {} managed lifecycles. {summary}{suffix} No process was stopped.",
                plan.control.sessions.len(),
                plan.control.processes.len(),
            ),
        )
        .unwrap_or_else(|failure| failure)
    }

    pub(in crate::process) async fn preflight_relaunch(
        &self,
        plan: &mut LaunchPlan,
        admission: &Admission,
        deadline: &Deadline,
    ) -> Result<Option<ImagePair>> {
        plan.input.require_launch_mode(plan.profile.provider)?;
        if plan.replayed {
            return Ok(None);
        }
        let configuration = self.live_configuration();
        crate::project_instructions::refuse_private_resume(
            &self.store,
            deadline,
            &configuration,
            plan,
            admission,
        )
        .await?;
        let images = if plan.profile.provider == se_store::Provider::Grapt {
            // Only probe children (kill-on-drop) and image pins exist here.
            // Native allocation and store commits remain owned after this wait.
            Some(
                self.preflight
                    .readiness(self.grapt().preflight_grapt(plan, deadline))
                    .await?,
            )
        } else {
            None
        };
        if plan.profile.provider == se_store::Provider::Acp {
            self.preflight_acp(plan, admission, deadline).await?;
        }
        if let Err(failure) = self.check_resume_source(plan, admission, deadline).await {
            if !plan.input.override_live
                || matches!(failure.body.detail(), Detail::CapabilityInvalid(_))
            {
                return Err(failure);
            }
            plan.start_new_conversation(format!("Forced relaunch preserved the previous history and starts a new conversation because its saved source could not be resumed: {failure}"));
        }
        Ok(images)
    }
}

pub(super) fn combine_reports(mut reports: Vec<TakeoverReport>) -> Result<TakeoverReport> {
    if reports.is_empty() {
        return Err(error(
            "takeover session cleanup",
            "No retained native lifecycle could close the active session binding; no successor was launched",
        ));
    }
    let mut first = reports.remove(0);
    if !reports.is_empty() {
        first.previous_sessions.push(first.previous_session.clone());
    }
    for report in reports {
        first.previous_sessions.push(report.previous_session);
        first.new_conversation |= report.new_conversation;
        first.external_services.extend(report.external_services);
        first.inventory_failure = match (first.inventory_failure.take(), report.inventory_failure) {
            (Some(first), Some(next)) => Some(format!("{first}; {next}")),
            (first, next) => first.or(next),
        };
        first.jobs_stopped.extend(report.jobs_stopped);
        first.jobs_remaining.extend(report.jobs_remaining);
        first.jobs_unproved.extend(report.jobs_unproved);
        first.witness.push_str("; ");
        first.witness.push_str(&report.witness);
    }
    first.jobs_stopped.sort_by_key(|job| job.pid);
    first.jobs_remaining.sort_by_key(|job| job.pid);
    Ok(first)
}

#[cfg(all(test, feature = "listener", target_os = "linux"))]
mod tests {
    use super::*;
    use crate::process::live_work::tests::{planned, rooted_agent};
    use crate::runtime::test_support::{
        Check, bound, coordinator_options, prepared_host, release_host, request, revision, session,
    };
    use se_store::{
        Actor, ContainmentFact, InputText, NativeCustody, RecordedIdentity, RootIdentityState,
        SessionSurface, WriterClient,
    };

    #[test]
    fn settlement_replan_replays_the_winning_launch_without_takeover() -> Check {
        let f = rooted_agent()?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async {
            let host = prepared_host(&f, &rt).await?;
            let coordinator =
                LaunchCoordinator::open(&host, coordinator_options()?, &bound()?).await?;
            let admission = coordinator.owner_project_admission(&f.project);

            // The first snapshot observes an external seat, so settlement
            // must reconcile and replan even if a different call won the race.
            let old = session::session()?;
            let mut seat = session::prepared(&f, &old, &f.a);
            if let EventBody::SessionPrepared { surface, .. } = &mut seat {
                *surface = Some(SessionSurface::External);
            }
            coordinator
                .store
                .writer
                .submit(f.batch(
                    admission.clone(),
                    Some(request("prepare-seat")?),
                    vec![seat],
                )?)?
                .await?;
            let (mut stale, _) = planned(&coordinator, &admission, &f.a).await?;
            stale.input.override_live = true;
            assert!(!stale.replayed);
            assert_eq!(takeover_gate(&stale.control), TakeoverGate::ExternalSeat);

            // Commit a real reservation under the same key between snapshots.
            coordinator
                .store
                .writer
                .submit(f.batch(
                    admission.clone(),
                    Some(request("revoke-seat")?),
                    vec![EventBody::SessionRevoked {
                        session: old,
                        expected: revision(1)?,
                        reason: InputText::Inline("revoked".into()),
                    }],
                )?)?
                .await?;
            let (mut winner, _) = planned(&coordinator, &admission, &f.a).await?;
            winner.input.override_live = true;
            let session = winner.session.clone();
            let identity = ProcessIdentityRecord {
                record: winner.lifecycle.clone(),
                principal: Actor::Agent(f.a.clone()),
                session: Some(session.clone()),
                root_identity: RootIdentityState::NoChildCreated,
                instance: RecordedIdentity::Absent {
                    reason: "reserved".into(),
                },
                custody: NativeCustody {
                    format_version: 1,
                    record: vec![1],
                },
                containment: ContainmentFact::NotLaunched,
            };
            coordinator
                .store
                .commit(
                    admission.clone(),
                    &bound()?,
                    Some(winner.seed.clone()),
                    move |kernel, cx| {
                        se_core::ops::process_commit::reserve(
                            kernel, &winner, identity, [1; 32], [2; 32], cx,
                        )
                    },
                )
                .await?;
            let (settled, takeover) = coordinator
                .settle_before_launch(stale, &admission, &bound()?)
                .await?;
            assert!(settled.replayed);
            assert_eq!(settled.session, session);
            assert_eq!(takeover_gate(&settled.control), TakeoverGate::Confirmation);
            assert!(!takeover, "a replay must never replace its own successor");
            drop(coordinator);
            release_host(&f, host).await
        })
    }
}
