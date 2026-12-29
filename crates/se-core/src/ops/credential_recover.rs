//! Offline recovery of a deleted machine credential. The saved store must
//! still exist; a credential that is present in any form is never replaced.
use super::inputs::Validate;
use schemars::JsonSchema;
use se_types::Result;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CredentialRecover {}
impl Validate for CredentialRecover {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

/// No field carries the credential, a digest of it or any part of it.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct CredentialRecoverOutput {
    /// The state home that was recovered or checked.
    pub home: String,
    /// `recovered` or `already_present`.
    pub outcome: String,
    /// Whether this call created a new credential.
    pub recovered: bool,
    pub detail: String,
    pub next: String,
}
impl CredentialRecoverOutput {
    pub fn recovered(home: String, next: String) -> Self {
        Self {
            home,
            outcome: "recovered".into(),
            recovered: true,
            detail: "Created a new protected machine credential. Saved projects, agents and history were not changed. If remote access is enabled, the next start signs out paired machines, which must reconnect through SSH setup.".into(),
            next,
        }
    }
    pub fn already_present(home: String, next: String) -> Self {
        Self {
            home,
            outcome: "already_present".into(),
            recovered: false,
            detail: "A valid protected machine credential is already present; nothing was changed."
                .into(),
            next,
        }
    }
}
