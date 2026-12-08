//! Which MCP tools and instructions apply to a bearer's admitted scope. The
//! Chief of Staff's coordination home has no repository, so neither Atlas nor
//! project instructions apply to it.
use super::{AdmissionContext, admission::Pending};
use se_core::{project_row::ProjectRow, store_error::store_error};
use se_store::{Scope, Snapshot};
use se_types::{ProjectId, Result};

impl AdmissionContext {
    /// The bearer's bound project and its row; `None` outside a project.
    /// Discovery may run before activation, as in `check_session`.
    pub fn mcp_bound_project(
        &self,
        secret: &se_types::Secret,
    ) -> Result<Option<(ProjectId, ProjectRow)>> {
        let phase = self.reads.read_phase().map_err(|e| store_error(&e))?;
        let admitted = self.check_generation(&phase).and_then(|()| {
            self.credential_in(&phase, secret, crate::MCP_BEARER_PURPOSE, Pending::Discover)
        });
        let (admission, project) = match admitted {
            Ok(admission) => match admission.scope.clone() {
                Scope::Project(project) => (admission, project),
                _ => return super::executor::close_read(Ok(None), phase.close()),
            },
            Err(error) => return super::executor::close_read(Err(error), phase.close()),
        };
        let mut read = phase
            .into_snapshot(se_core::admission::read_scope(&admission))
            .map_err(|e| store_error(&e))?;
        let bound = se_core::project_row::current(&mut read, project.clone(), "MCP bound project")
            .map(|row| Some((project, row)));
        super::executor::close_read(bound, read.close())
    }

    /// The Owner's private instructions for the bearer's repository project;
    /// none for the coordination home or without a loaded configuration.
    pub fn mcp_project_instructions(&self, secret: &se_types::Secret) -> Result<Option<String>> {
        match &self.configuration {
            Some(configuration) => crate::project_instructions::for_project(configuration, || {
                self.mcp_bound_project(secret)
            }),
            None => Ok(None),
        }
    }
}
