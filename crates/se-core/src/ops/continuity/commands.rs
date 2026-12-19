//! Typed recovery commands share one home/project prefix before packet sizing.
use super::identity::{HandoffIdentity, Identity};
use crate::ops::AgentCommand;
use se_types::{ProjectId, Result, SeError};
use std::path::Path;

pub(super) fn scoped(
    command_home: Option<&Path>,
    project: &ProjectId,
    words: impl IntoIterator<Item = String>,
) -> Result<AgentCommand> {
    let mut argv = vec!["se".into()];
    if let Some(home) = command_home {
        let home = AgentCommand::home_argument(home).ok_or_else(|| {
            SeError::invalid("continuity command home", AgentCommand::HOME_UNAVAILABLE)
        })?;
        argv.extend(["--home".into(), home.into()]);
    }
    argv.extend(["--project".into(), project.to_string()]);
    argv.extend(words);
    AgentCommand::from_argv(argv).ok_or_else(|| {
        SeError::invalid(
            "continuity command",
            "portable arguments without line breaks",
        )
    })
}

impl HandoffIdentity {
    pub(super) fn command(&self, words: impl IntoIterator<Item = String>) -> Result<AgentCommand> {
        scoped(self.command_home.as_deref(), &self.project.id, words)
    }
}

impl Identity {
    pub(super) fn command(&self, words: impl IntoIterator<Item = String>) -> Result<AgentCommand> {
        scoped(
            self.command_home.as_deref(),
            &self.principal.project.id,
            words,
        )
    }
    pub(super) fn history(&self) -> Result<AgentCommand> {
        self.command(["history".into(), "--kind".into(), "session.turn".into()])
    }
    pub(super) fn working_state(&self) -> Result<AgentCommand> {
        self.command([
            "working-state".into(),
            "--agent".into(),
            self.principal.agent.id.to_string(),
        ])
    }
}
