//! What a remote launch may do, as the source caps it and the destination
//! Owner reviews it.
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The sandbox a launched agent runs in, ordered by breadth.
#[derive(
    Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum LaunchSandbox {
    ReadOnly,
    WorkspaceWrite,
    FullAccess,
}

/// The unattended preset a launched agent's harness enforces, ordered by breadth.
#[derive(
    Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum LaunchPreset {
    Locked,
    Default,
    Full,
}

/// Every capability dimension delegation compares: the sandbox, unattended
/// preset, network access, and writes to a dedicated workspace's Git metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LaunchAccess {
    pub sandbox: LaunchSandbox,
    pub preset: LaunchPreset,
    pub network: bool,
    pub git_write: bool,
}

impl LaunchAccess {
    /// Whether this ceiling admits `child` in every dimension. Full access is
    /// never admitted: remote delegation stays below it.
    pub fn admits(&self, child: &Self) -> bool {
        child.sandbox != LaunchSandbox::FullAccess
            && child.sandbox <= self.sandbox
            && child.preset <= self.preset
            && (self.network || !child.network)
            && (self.git_write || !child.git_write)
    }
}

/// A destination agent's saved profile revision and its effective access
/// under the destination's configuration, as shown to its Owner. The digest
/// seals both with the saved profile itself, so consent given to one review
/// never covers a later profile or configuration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LaunchReview {
    pub profile: u64,
    pub access: LaunchAccess,
    pub digest: String,
}
