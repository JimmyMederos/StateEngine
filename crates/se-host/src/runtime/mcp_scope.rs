//! Which MCP tools apply to a bearer's admitted scope. The Chief of Staff's
//! coordination home has no repository, so Atlas never applies to it.
use super::{AdmissionContext, admission::Pending};
use se_core::store_error::store_error;
use se_store::{Scope, Snapshot};
use se_types::Result;

impl AdmissionContext {
    /// Whether the bearer's bound project is the Chief of Staff's coordination
    /// home, which never has Atlas. Discovery may run before activation, as in
    /// `check_session`.
    pub fn mcp_coordination_home(&self, secret: &se_types::Secret) -> Result<bool> {
        let phase = self.reads.read_phase().map_err(|e| store_error(&e))?;
        let admitted = self.check_generation(&phase).and_then(|()| {
            self.credential_in(&phase, secret, crate::MCP_BEARER_PURPOSE, Pending::Discover)
        });
        let (admission, project) = match admitted {
            Ok(admission) => match admission.scope.clone() {
                Scope::Project(project) => (admission, project),
                _ => return super::executor::close_read(Ok(false), phase.close()),
            },
            Err(error) => return super::executor::close_read(Err(error), phase.close()),
        };
        let mut read = phase
            .into_snapshot(se_core::admission::read_scope(&admission))
            .map_err(|e| store_error(&e))?;
        let home = read
            .project(project)
            .map_err(|e| store_error(&e))
            .and_then(|record| {
                se_core::scope::require_present(
                    record,
                    "MCP bound project",
                    "Relaunch the agent in a registered project.",
                )
            })
            .and_then(|record| {
                se_core::project_row::read(&record)
                    .map_err(|why| se_core::scope::unreadable("MCP bound project", why))
            })
            .map(|row| {
                matches!(
                    row,
                    se_core::project_row::ProjectRow::CoordinationHome { .. }
                )
            });
        super::executor::close_read(home, read.close())
    }
}
