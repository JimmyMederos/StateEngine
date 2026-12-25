//! Which MCP tools and instructions apply to a bearer's admitted scope. The
//! Chief of Staff's coordination home has no repository, so neither Atlas nor
//! project instructions apply to it.
use super::{AdmissionContext, admission::Pending, executor::close_read};
use se_core::{project_row::ProjectRow, store_error::store_error};
use se_store::{Actor, Admission, Scope, Snapshot};
use se_types::{ProjectId, Result};

impl AdmissionContext {
    /// The bearer's bound project and its row; `None` outside a project.
    pub fn mcp_bound_project(
        &self,
        secret: &se_types::Secret,
    ) -> Result<Option<(ProjectId, ProjectRow)>> {
        let (phase, admission) = self.mcp_admission(secret)?;
        let project = match admission.scope.clone() {
            Scope::Project(project) => project,
            Scope::Registry => return close_read(Ok(None), phase.close()),
        };
        let mut read = phase
            .into_snapshot(se_core::admission::read_scope(&admission))
            .map_err(|e| store_error(&e))?;
        let bound = se_core::project_row::current(&mut read, project.clone(), "MCP bound project")
            .map(|row| Some((project, row)));
        close_read(bound, read.close())
    }

    /// The bound agent's saved role, resolved on the bearer's own admission
    /// pin even when the project has no configured instructions file.
    pub fn mcp_agent_role(&self, secret: &se_types::Secret) -> Result<Option<String>> {
        let (phase, seat) = self.mcp_admission(secret)?;
        let Actor::Agent(agent) = seat.actor.clone() else {
            return close_read(Ok(None), phase.close());
        };
        let mut read = phase
            .into_snapshot(se_core::admission::read_scope(&seat))
            .map_err(|e| store_error(&e))?;
        let role = match read
            .principal(Actor::Agent(agent))
            .map_err(|e| store_error(&e))
        {
            Ok(se_types::Read::Present { value }) => {
                se_core::ops::agent::principal_name_role(&value).map(|(_, role)| role)
            }
            Ok(_) => Ok(None),
            Err(error) => Err(error),
        };
        close_read(role, read.close())
    }

    /// The Owner's private instructions for the bearer's repository project,
    /// resolved on the bearer's own admission pin.
    pub fn mcp_project_instructions(&self, secret: &se_types::Secret) -> Result<Option<String>> {
        let Some(configuration) = self.refresh_configuration()? else {
            return Ok(None);
        };
        let (phase, seat) = self.mcp_admission(secret)?;
        let owner = Actor::Human(self.owner.clone());
        crate::project_instructions::on_pin(&configuration, phase, &seat, owner)?
            .map_or(Ok(None), |source| source.read())
    }

    /// The bearer's admission and its pin. Discovery may run before
    /// activation, as in `check_session`.
    fn mcp_admission(&self, secret: &se_types::Secret) -> Result<(se_store::ReadPhase, Admission)> {
        let phase = self.reads.read_phase().map_err(|e| store_error(&e))?;
        let admitted = self.check_generation(&phase).and_then(|()| {
            self.credential_in(&phase, secret, crate::MCP_BEARER_PURPOSE, Pending::Discover)
        });
        match admitted {
            Ok(admission) => Ok((phase, admission)),
            Err(error) => close_read(Err(error), phase.close()),
        }
    }
}
