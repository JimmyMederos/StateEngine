//! Diagnose a missing retained transcript before any new provider preparation.
use super::*;
pub(in crate::process) mod replay;
use crate::client::lease::Deadline;
use se_core::ops::{AgentCommand, agent_launch::LaunchPlan};
use se_store::Admission;
use se_types::{Read, SeError};

impl LaunchCoordinator {
    pub(super) async fn check_resume_source(
        &self,
        plan: &LaunchPlan,
        admission: &Admission,
        deadline: &Deadline,
    ) -> Result<()> {
        let Read::Present { value } = &plan.conversation else {
            return Ok(());
        };
        if plan.input.fresh() {
            return Ok(());
        }
        let conversation = value.as_str().to_owned();
        let selected = plan.clone();
        let source = self
            .store
            .read(admission.clone(), deadline, move |cx| {
                se_harness::observation::resume_source(&selected, cx.read)
            })
            .await
            .map_err(|mut failure| {
                let se_types::Detail::CapabilityInvalid(detail) = failure.body.detail() else {
                    return failure;
                };
                let mut detail = detail.clone();
                let command = AgentCommand::launch_in_home(&plan.agent.id, &self.options.home, &plan.project.id, false)
                    .map(|c| match &plan.input.resume {
                        Some(se_types::ResumeSelection::Session(s)) => c.with_detach(plan.input.detach).with_resume_session(s),
                        _ => c.with_detach(plan.input.detach),
                    });
                detail.next_step = match command {
                    Some(command) => format!("Only the project Owner, the agent itself or the active project captain may read this saved capture source. Omit resume to launch a fresh conversation, or ask the project Owner to use se launch from their own terminal. {}: {}", AgentCommand::instruction("Run"), command.command),
                    None => AgentCommand::HOME_UNAVAILABLE.into(),
                };
                failure.body = se_types::ErrorBody::new(se_types::Detail::CapabilityInvalid(detail));
                failure
            })?;
        let Some(path) = source.map(|s| s.to_local()).transpose()? else {
            return Ok(());
        };
        let selected = plan.clone();
        let home = self.options.home.clone();
        self.store.pool.run_owned(deadline, move || {
            let reason = match se_proc::NativeSourcePin::open(&path) {
                Ok(Some(_)) => return Ok(()),
                Ok(None) => format!("The saved transcript is missing at {}. No provider was launched.", path.display()),
                Err(error) => format!("The saved transcript cannot be read at {}: {error}. No provider was launched.", path.display()),
            };
            let mut error = SeError::new(se_types::Detail::ResumeReferenceUnverifiable(
                se_types::details::ResumeReferenceUnverifiable {
                    agent: selected.agent.id.clone(),
                    conversation,
                    reason,
                },
            ));
            let (text, command) = match AgentCommand::launch_in_home(&selected.agent.id, &home, &selected.project.id, true)
                .map(|command| command.with_detach(selected.input.detach))
            {
                Some(command) => (
                    format!("Restore the original transcript to resume it, or start a new conversation explicitly. Captured history is retained. {}: {}", AgentCommand::instruction("Run"), command.command),
                    Some(se_types::Cmd::Se { argv: se_types::Argv::from_op(&command)? }),
                ),
                None => (AgentCommand::HOME_UNAVAILABLE.into(), Some(se_types::Cmd::Manual)),
            };
            error.body = error.body.with_remedy(se_types::Remedy { text, command });
            Err(error)
        }).await
    }
}
