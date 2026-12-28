//! Two-phase status observation shared by CLI and hosted consumers. SQL facts
//! are copied first; native reads run only after the caller closes its snapshot.
use crate::model::SessionIdentity;
use se_core::ops::{AgentRow, ConversationView, ResumeCommand, SessionView};
use se_core::ops::{PendingFact, PendingRecovery, RecoveryNextAction, RecoveryPending};
use se_store::{ProcessIdentityRecord, SourceEvidence};
use se_types::{ProjectId, Read, RecoveryPendingReason, Result, SeError};
use std::time::Instant;
mod approval;
mod background;
pub use background::{busy, row as background};
pub(crate) mod capture;
mod native;
pub mod output;
mod plan;
pub use plan::acp_crash_source_settled;
pub use plan::prepare_agent_observation;
pub use plan::resume_source;

pub enum RecordedExit {
    Other,
    Reboot,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ResumeHarness {
    Matches,
    Changed,
}

struct ControlFailure {
    reason: RecoveryPendingReason,
    detail: String,
}

pub struct AgentObservationPlan {
    project: ProjectId,
    /// The command home and the reader for its protected machine identity.
    command_home: Option<(std::path::PathBuf, MachineIdentity)>,
    identity: Option<SessionIdentity>,
    row: AgentRow,
    process: Read<ProcessIdentityRecord>,
    recorded_exit: RecordedExit,
    capture: Read<SourceEvidence>,
    control_failure: Option<ControlFailure>,
    recovery_actions: Option<std::result::Result<Vec<RecoveryNextAction>, String>>,
    status_attention: bool,
    setup_expired: bool,
    setup_retryable: bool,
    recorded_provider: Option<se_types::Provider>,
    resume_harness: ResumeHarness,
}
impl AgentObservationPlan {
    pub fn with_status_attention(mut self) -> Self {
        self.status_attention = true;
        self
    }
    /// Every plan's identity names the row's own recorded session.
    fn new(
        project: ProjectId,
        row: AgentRow,
        process: Read<ProcessIdentityRecord>,
        recorded_exit: RecordedExit,
        capture: Read<SourceEvidence>,
    ) -> Self {
        let identity = row
            .session
            .session_id
            .clone()
            .map(|session| SessionIdentity {
                project: project.clone(),
                agent: row.id.clone(),
                session,
            });
        let resume_harness = if se_core::ops::advises_harness_changed(&row.session, &row.resume) {
            ResumeHarness::Changed
        } else {
            ResumeHarness::Matches
        };
        Self {
            project,
            command_home: None,
            identity,
            row,
            process,
            recorded_exit,
            capture,
            control_failure: None,
            recovery_actions: None,
            status_attention: false,
            setup_expired: false,
            setup_retryable: false,
            recorded_provider: None,
            resume_harness,
        }
    }
    /// Scoped remote metadata already passed the grant-filtered read port.
    pub fn remote(
        project: ProjectId,
        row: AgentRow,
        process: Read<ProcessIdentityRecord>,
        recorded_exit: RecordedExit,
        session: Option<&se_store::ProjectionRecord>,
    ) -> Self {
        let capture = Read::Absent {
            checked: "remote list does not request private transcript custody".into(),
        };
        Self {
            setup_expired: session.is_some_and(se_core::ops::agent_launch::expired_attended_setup),
            setup_retryable: session
                .is_some_and(se_core::ops::agent_launch::retryable_attended_setup),
            ..Self::new(project, row, process, recorded_exit, capture)
        }
    }

    /// Home for printed commands, plus the reader for its protected machine identity.
    pub fn with_command_home(mut self, home: &std::path::Path, machine: MachineIdentity) -> Self {
        self.command_home = Some((home.to_owned(), machine));
        self
    }
}
pub struct AgentObservation {
    identity: Option<SessionIdentity>,
    agent: se_types::AgentId,
    session: SessionView,
    conversation: ConversationView,
    resume: ResumeCommand,
    pending: Option<se_core::ops::PendingFact>,
}
impl AgentObservation {
    /// Observed harness attention for status, separate from native liveness.
    pub fn pending(&self) -> Option<&se_core::ops::PendingFact> {
        self.pending.as_ref()
    }
    pub fn apply(self, row: &mut AgentRow) -> Result<()> {
        if row.id != self.agent
            || row.session.session_id.as_ref() != self.identity.as_ref().map(|id| &id.session)
        {
            degrade(
                row,
                &invalid("the exact agent and session from the observed SQL snapshot"),
            );
            return Ok(());
        }
        row.session = self.session;
        row.conversation = self.conversation;
        row.resume = self.resume;
        Ok(())
    }
}
fn launch_command(plan: &AgentObservationPlan, fresh: bool) -> Option<se_core::ops::AgentCommand> {
    match &plan.command_home {
        Some((home, _)) => {
            se_core::ops::AgentCommand::launch_in_home(&plan.row.id, home, &plan.project, fresh)
        }
        None => Some(se_core::ops::AgentCommand::launch(
            &plan.row.id,
            None,
            Some(&plan.project),
            fresh,
        )),
    }
}
fn apply_control_failure(plan: &mut AgentObservationPlan) {
    let Some(failure) = &plan.control_failure else {
        return;
    };
    let reason = &failure.detail;
    let inventory = plan.recovery_actions.take().unwrap_or_else(|| {
        Err("Final capture failed after the control snapshot closed. Refresh status to check recovery actions.".into())
    });
    let stop_offered = inventory
        .as_ref()
        .is_ok_and(|actions| actions.contains(&RecoveryNextAction::Stop));
    let recovery = RecoveryPending::new(failure.reason, inventory);
    plan.row.session.recovery = Some(recovery.clone());
    plan.row.resume.recovery = Some(recovery);
    plan.row.session.state = "recovery-pending".into();
    plan.row.resume.ready = false;
    plan.row.resume.mode = "reconcile".into();
    let stop = match &plan.command_home {
        Some((home, _)) => {
            se_core::ops::AgentCommand::stop_in_home(&plan.row.id, home, &plan.project)
        }
        None => Some(se_core::ops::AgentCommand::stop(
            &plan.row.id,
            None,
            Some(&plan.project),
        )),
    };
    let remedy = if !stop_offered {
        "Check the current control inventory before attempting to stop or replace this session."
            .into()
    } else {
        stop.map_or_else(
            || se_core::ops::AgentCommand::HOME_UNAVAILABLE.into(),
            |stop| {
                format!(
                    "Run `{}` to reconcile exact native ownership before resuming.",
                    stop.command
                )
            },
        )
    };
    plan.row.resume.reason = Some(format!(
        "Agent {} ({}) session {}: {reason}. Preserve the original provider and session; restore its protected custody/session records. {remedy}",
        plan.row.name,
        plan.row.id,
        plan.identity
            .as_ref()
            .map(|id| id.session.as_str())
            .unwrap_or("unknown"),
    ));
    plan.row.resume.command = None;
    plan.row.resume.argv = None;
}
/// The stdio bridge an external seat's own client runs; StateEngine never
/// launches or resumes that seat itself.
fn bridge_command(plan: &AgentObservationPlan) -> Option<se_core::ops::AgentCommand> {
    let home = match &plan.command_home {
        Some((home, _)) => Some(se_core::ops::AgentCommand::home_argument(home)?),
        None => None,
    };
    Some(se_core::ops::AgentCommand::external_bridge(
        &plan.row.id,
        home,
        Some(&plan.project),
    ))
}
fn apply_resume_and_setup(plan: &mut AgentObservationPlan) {
    if plan.row.resume.argv.is_some() {
        let command = if se_core::ops::agent_status::advises_external_bridge(
            &plan.row.session,
            &plan.row.resume,
        ) {
            bridge_command(plan)
        } else {
            launch_command(plan, plan.row.resume.mode == "new").map(|command| {
                command.with_detach(plan.row.session.surface.as_deref() != Some("window"))
            })
        };
        if let Some(command) = command {
            plan.row.resume.command = Some(command.command);
            plan.row.resume.argv = Some(command.argv);
        } else {
            plan.row.resume.ready = false;
            plan.row.resume.reason = Some(se_core::ops::AgentCommand::HOME_UNAVAILABLE.into());
            plan.row.resume.command = None;
            plan.row.resume.argv = None;
        }
    }
    let live = matches!(&plan.row.session.liveness, Read::Present { value } if value == "live");
    if plan.setup_retryable && plan.control_failure.is_none() {
        if live {
            plan.row.session.state = if plan.setup_expired {
                "setup-expired"
            } else {
                "setup-failed"
            }
            .into();
        }
        plan.row.resume.ready = false;
        plan.row.resume.mode = "new".into();
        plan.row.resume.reason = Some(if plan.setup_expired {
            "Setup took longer than 10 minutes, so this window isn't connected to StateEngine. Finish Claude's welcome, then launch this agent again; completed onboarding is retained."
        } else {
            "The replacement setup failed before connecting to StateEngine. Launch this agent again to retry; completed onboarding and existing mail holds are retained."
        }.into());
        let command = launch_command(plan, true).map(|command| command.with_detach(false));
        plan.row.resume.command = command.as_ref().map(|command| command.command.clone());
        plan.row.resume.argv = command.map(|command| command.argv);
    } else if live
        && plan.control_failure.is_none()
        && plan.row.provider == se_config::config_policy::Provider::Claude
        && plan.row.session.surface.as_deref() == Some("window")
        && plan.row.session.recorded_state.as_deref() == Some("prepared")
    {
        plan.row.session.state = "starting".into();
        plan.row.resume.reason = Some("Waiting for Claude to connect. Complete any welcome or workspace trust prompt in its window; StateEngine is still watching the same process.".into());
        plan.row.resume.mode = "running".into();
    }
}
/// Reads the protected machine identity under a command home. The caller owns
/// the state files, so it resolves the identity for the reboot proof.
pub type MachineIdentity = fn(&std::path::Path) -> Result<se_types::MachineId>;

pub fn observe_agent(
    mut plan: AgentObservationPlan,
    deadline: Instant,
) -> Result<AgentObservation> {
    // A move closes the local session. Historical setup or control failures
    // cannot offer a new launch, recovery action or approval in this home.
    let pending = if plan.row.moved.is_some() {
        None
    } else {
        observe_local(&mut plan, deadline)
    };
    Ok(AgentObservation {
        identity: plan.identity,
        agent: plan.row.id,
        session: plan.row.session,
        conversation: plan.row.conversation,
        resume: plan.row.resume,
        pending,
    })
}

fn observe_local(plan: &mut AgentObservationPlan, deadline: Instant) -> Option<PendingFact> {
    // An external seat's reconnect advice is not a managed resume: provider
    // capture never replaces it. Managed sessions keep the capture check,
    // except where a moved or imported agent has nothing here to resume.
    let settled = se_core::ops::agent_status::advice_is_settled(&plan.row);
    let observed = (|| {
        bound(deadline)?;
        if plan.identity.is_some() && !matches!(&plan.process, Read::Unreadable { .. }) {
            native::observe(plan, deadline)?;
            if !settled {
                capture::observe(plan, deadline)?;
            }
        }
        Ok(())
    })();
    if let Err(error) = observed {
        degrade(&mut plan.row, &error);
    }
    apply_control_failure(plan);
    apply_resume_and_setup(plan);
    recovery_attention(plan).or_else(|| approval::observe(plan, deadline))
}

fn recovery_attention(plan: &AgentObservationPlan) -> Option<PendingFact> {
    if !plan.status_attention {
        return None;
    }
    let session_id = plan.identity.as_ref()?.session.clone();
    let advice = plan.row.session.recovery.clone()?;
    Some(PendingFact {
        what: format!("session recovery {session_id}"),
        detail: plan.row.resume.reason.clone()?,
        since: None,
        recovery: Some(PendingRecovery { session_id, advice }),
    })
}

fn invalid(reason: &str) -> SeError {
    SeError::invalid("agent session observation", reason)
}
fn unreadable<T>(subject: &str, error: impl std::fmt::Display) -> Read<T> {
    Read::Unreadable {
        source: subject.into(),
        reason: error.to_string(),
        error: None,
    }
}
fn bound(deadline: Instant) -> Result<()> {
    if Instant::now() >= deadline {
        return Err(invalid(
            "native observations within the original read deadline",
        ));
    }
    Ok(())
}

// Keep a malformed or unreadable agent local to its row. Other agents and the
// finite page's continuation remain available to both hosted and CLI readers.
fn degrade(row: &mut AgentRow, error: &SeError) {
    row.session.recovery = None;
    row.resume.recovery = None;
    row.session.state = "unknown".into();
    row.session.end_reason = None;
    row.session.process = None;
    row.session.observed_at = None;
    row.session.liveness = Read::Unreadable {
        source: "agent session observation".into(),
        reason: error.to_string(),
        error: Some(Box::new(error.body.clone())),
    };
    row.conversation.state = "unverifiable".into();
    row.resume.ready = false;
    row.resume.mode = "unavailable".into();
    row.resume.reason = Some(error.to_string());
    row.resume.command = None;
    row.resume.argv = None;
}
fn missing<T, U>(read: Read<T>) -> Read<U> {
    match read {
        Read::Present { .. } => {
            unreadable("agent session observation", "expected a non-present read")
        }
        Read::Absent { checked } => Read::Absent { checked },
        Read::Unknown { what } => Read::Unknown { what },
        Read::Unreadable {
            source,
            reason,
            error,
        } => Read::Unreadable {
            source,
            reason,
            error,
        },
    }
}

#[cfg(test)]
mod moved_tests {
    use super::*;
    use serde_json::json;
    use std::time::Duration;

    type Check<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

    /// The row at the SQL boundary already says where the agent went.
    fn moved_plan(session: SessionView) -> Check<AgentObservationPlan> {
        let row = serde_json::from_value(json!({
            "id": se_types::AgentId::from_parts(1, [1; 10])?,
            "name": "mover", "provider": "claude", "profile": "default",
            "session": session, "conversation": {"state": "unverifiable"},
            "moved": {"to": "laptop", "moved_at": "2026-01-01T00:00:00Z"},
            "resume": {"ready": false, "mode": "moved", "reason": "continue on laptop"}
        }))?;
        Ok(AgentObservationPlan::new(
            ProjectId::from_parts(1, [2; 10])?,
            row,
            Read::Unknown {
                what: "historical process".into(),
            },
            RecordedExit::Other,
            Read::Absent {
                checked: "no local capture".into(),
            },
        )
        .with_status_attention())
    }

    fn preserves_move(plan: AgentObservationPlan) -> Check {
        let mut row = plan.row.clone();
        let session = serde_json::to_value(&row.session)?;
        let resume = serde_json::to_value(&row.resume)?;
        let observation = observe_agent(plan, Instant::now() + Duration::from_secs(5))?;
        assert!(observation.pending().is_none());
        observation.apply(&mut row)?;
        assert_eq!(serde_json::to_value(row.resume)?, resume);
        assert_eq!(serde_json::to_value(row.session)?, session);
        Ok(())
    }

    #[test]
    fn expired_claude_setup_cannot_relaunch_a_moved_agent() -> Check {
        let mut session = se_core::ops::unobserved_session();
        session.session_id = Some(se_types::SessionId::from_parts(1, [3; 10])?);
        session.surface = Some("window".into());
        session.recorded_state = Some("revoked".into());
        session.state = "stopped".into();
        session.process_state = Read::Present {
            value: "exited".into(),
        };
        let mut plan = moved_plan(session)?;
        plan.setup_expired = true;
        plan.setup_retryable = true;
        preserves_move(plan)
    }

    #[test]
    fn owner_released_stop_unproved_cannot_recover_a_moved_agent() -> Check {
        let mut session = se_core::ops::unobserved_session();
        session.session_id = Some(se_types::SessionId::from_parts(1, [4; 10])?);
        session.recorded_state = Some("ended".into());
        session.process_state = Read::Present {
            value: "stop-unproved".into(),
        };
        let mut plan = moved_plan(session)?;
        plan.control_failure = Some(ControlFailure {
            reason: RecoveryPendingReason::OwnershipUnproved,
            detail: "stop could not be proved before owner release".into(),
        });
        plan.recovery_actions = Some(Ok(Vec::new()));
        preserves_move(plan)
    }
}
