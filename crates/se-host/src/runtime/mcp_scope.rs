//! Which MCP tools and instructions apply to a bearer's admitted scope. The
//! Chief of Staff's coordination home has no repository, so neither Atlas nor
//! project instructions apply to it.
use super::{AdmissionContext, admission::Pending, executor::close_read};
use se_core::project_row::ProjectRow;
use se_store::{Actor, Admission, Scope};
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
        super::with_snapshot(phase, se_core::admission::read_scope(&admission), |read| {
            se_core::project_row::current(read, project.clone(), "MCP bound project")
                .map(|row| Some((project, row)))
        })
    }

    /// The bound agent's saved role, resolved on the bearer's own admission
    /// pin even when the project has no configured instructions file.
    pub fn mcp_agent_role(&self, secret: &se_types::Secret) -> Result<Option<String>> {
        let (phase, seat) = self.mcp_admission(secret)?;
        let Actor::Agent(agent) = seat.actor.clone() else {
            return close_read(Ok(None), phase.close());
        };
        super::with_snapshot(phase, se_core::admission::read_scope(&seat), |read| {
            se_core::ops::agent::read_agent_role(read, agent)
        })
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
        super::executor::check_phase(self.admission_phase()?, |phase| {
            self.credential_in(phase, secret, crate::MCP_BEARER_PURPOSE, Pending::Discover)
        })
    }
}
