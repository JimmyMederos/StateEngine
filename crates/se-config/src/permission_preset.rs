//! The permission presets every headless harness enforces alike.
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// What a headless agent may do with no person present to approve it.
/// Ordered strictly by breadth: `Locked < Default < Full`.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum Preset {
    /// Read and search only: no file edits and no shell.
    Locked,
    /// Each harness's native workspace/auto mode for editing files and running workspace commands.
    #[default]
    Default,
    /// Full access: each harness's native full-access mode (Codex danger-full-access, Claude bypassPermissions, ACP approve-all).
    Full,
}
impl Preset {
    pub fn is_default(&self) -> bool {
        *self == Self::Default
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Locked => "locked",
            Self::Default => "default",
            Self::Full => "full",
        }
    }
    /// The next stricter preset below this one, or `None` at `Locked`.
    pub fn lower(self) -> Option<Self> {
        match self {
            Self::Full => Some(Self::Default),
            Self::Default => Some(Self::Locked),
            Self::Locked => None,
        }
    }
}

/// Whether out-of-preset headless tool calls pause for Owner approval or stay non-interactive.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ApprovalMode {
    #[default]
    OwnerQueue,
    NonInteractive,
}

/// The permissions one headless launch enforces, resolved by the host.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LaunchPermissions {
    pub preset: Preset,
    pub network: bool,
    pub approval: ApprovalMode,
}
