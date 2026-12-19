//! The Chief of Staff: the Owner's controls for its coordination home and
//! attachments, its cross-project status and inbox, and the directives and
//! escalations it exchanges with attached projects' captains.
mod control;
pub mod directive;
pub mod inbox;
mod plan;
pub mod rollup;
mod route;
pub use control::{
    ChiefLaunch, ChiefLaunchOutput, ChiefResume, ChiefResumeOutput, ChiefStop, ChiefStopOutput,
};
pub use directive::{arrival_notice, directs};
pub use plan::{attachment, committed, init, show};
pub use rollup::{ChiefStatus, ChiefStatusOutput};
pub use route::{ChiefDirectiveKind, ChiefRoute};

use crate::ops::inputs::{Validate, name};
use schemars::JsonSchema;
use se_config::config_policy::Provider;
use se_types::{AgentId, IdempotencyKey, ProjectId, Read, Result};
use serde::{Deserialize, Serialize};

/// The managed Chief of Staff's private working directory inside the data
/// home: the coordination home has no repository root to run in.
pub fn working_directory(home: &std::path::Path) -> std::path::PathBuf {
    home.join("coordination")
}

/// The coordination home's ID and name when `record` is its project row:
/// its latest event is the designation, so the name is the creation's.
pub fn home_named(record: &se_store::ProjectionRecord) -> Option<(ProjectId, String)> {
    match &record.original.as_deref().unwrap_or(&record.current).body {
        se_store::EventBody::CoordinationHomeCreated { home, name, .. } => {
            Some((home.clone(), name.clone()))
        }
        _ => None,
    }
}

/// The saved name `se chief init` gives the Chief of Staff when none is named.
pub const DEFAULT_NAME: &str = "chief";

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChiefInit {
    /// Saved agent name; `chief` when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Native provider saved in the Chief of Staff's profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<Provider>,
    pub idempotency_key: IdempotencyKey,
}
impl Validate for ChiefInit {
    fn validate(&self) -> Result<()> {
        name("chief name", self.name.as_deref().unwrap_or(DEFAULT_NAME))
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChiefShow {}
impl Validate for ChiefShow {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

/// Attach the selected project; the CLI positional selects it like `-p`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChiefAttach {
    pub idempotency_key: IdempotencyKey,
}
impl Validate for ChiefAttach {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

/// Revoke the selected project's attachment; it takes effect at once.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChiefRevoke {
    pub idempotency_key: IdempotencyKey,
}
impl Validate for ChiefRevoke {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ChiefAgentView {
    pub id: AgentId,
    pub name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ChiefHomeView {
    pub project: ProjectId,
    pub name: String,
    pub chief: Option<ChiefAgentView>,
    /// How the Chief of Staff's own client connects as its external seat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect: Option<crate::ops::AgentCommand>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentStateView {
    Attached,
    Revoked,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ChiefAttachmentView {
    pub project: ProjectId,
    /// The project's current name; unreadable is reported, never blank.
    pub name: Read<String>,
    pub state: AttachmentStateView,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ChiefInitOutput {
    /// False when the coordination home already existed; nothing was written.
    pub created: bool,
    pub home: ChiefHomeView,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<se_types::WriteReceipt>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ChiefShowOutput {
    /// Absent until the Owner runs `se chief init`.
    pub home: Option<ChiefHomeView>,
    pub attachments: Vec<ChiefAttachmentView>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ChiefAttachOutput {
    pub project: ProjectId,
    pub name: String,
    pub commit: se_types::WriteReceipt,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ChiefRevokeOutput {
    pub project: ProjectId,
    pub name: String,
    pub commit: se_types::WriteReceipt,
}

/// What a committed coordination write reports.
pub enum ChiefThen {
    Init { key: IdempotencyKey },
    Attach { key: IdempotencyKey },
    Revoke { key: IdempotencyKey },
}
