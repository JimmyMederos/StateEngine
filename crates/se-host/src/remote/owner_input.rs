//! Native machine setup controls are separate from agent data operations.
use super::*;
use se_types::{IdempotencyKey, Result, SeError};
use serde::{Deserialize, Serialize};
#[derive(Debug, Serialize, Deserialize)]
#[serde(
    tag = "operation",
    content = "input",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum OwnerInput {
    #[cfg(feature = "remote")]
    Authorize(ssh::Authorization),
    Disconnect {
        alias: String,
        forget: bool,
    },
    Add {
        destination: String,
        alias: String,
        distribution: se_types::NativePath,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remote_home: Option<String>,
        #[cfg(feature = "remote")]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prepared_image: Option<ssh::PreparedImage>,
    },
    PrepareAdd {
        destination: String,
        alias: String,
    },
    Bootstrap {
        source_host: RemoteHostId,
    },
    MachineIdentity,
    #[cfg(feature = "remote")]
    PairingLaunchPermissions {
        alias: String,
        after: Option<RemoteTarget>,
        change: Option<LaunchPermissionChange>,
    },
    #[cfg(feature = "remote")]
    LaunchPermissions(ssh::LaunchPermissionsRequest),
    #[cfg(feature = "remote")]
    PairingPermissions {
        alias: String,
        after: Option<RemoteAgentAddress>,
        change: Option<SourcePermissionChange>,
    },
    #[cfg(feature = "remote")]
    LocalPairingPermissions {
        after: Option<RemoteAgentAddress>,
        change: Option<SourcePermissionChange>,
    },
    #[cfg(feature = "remote")]
    SourcePermissions(ssh::PermissionsRequest),
    Disable,
    Grants {
        after: Option<RemoteGrantId>,
        limit: u16,
    },
    Revoke {
        grant: RemoteGrantId,
        authority_revision: u64,
        key: IdempotencyKey,
    },
}
#[cfg(feature = "remote")]
pub use se_remote_host::{LaunchPermissionChange, SourcePermissionChange};
impl OwnerInput {
    #[cfg(feature = "remote")]
    pub(crate) fn initializes_resources(&self) -> bool {
        matches!(
            self,
            Self::Bootstrap { .. } | Self::Add { .. } | Self::PrepareAdd { .. }
        )
    }

    pub fn requires_terminal(&self) -> bool {
        #[cfg(feature = "remote")]
        if matches!(
            self,
            Self::PairingLaunchPermissions { .. }
                | Self::PairingPermissions { .. }
                | Self::LocalPairingPermissions { .. }
        ) {
            return true;
        }
        matches!(
            self,
            Self::Disable | Self::Grants { .. } | Self::Revoke { .. }
        )
    }
    pub fn key(&self) -> Option<&IdempotencyKey> {
        match self {
            #[cfg(feature = "remote")]
            Self::PairingLaunchPermissions { change, .. } => change.as_ref().map(|c| &c.key),
            #[cfg(feature = "remote")]
            Self::LaunchPermissions(r) => r.change.as_ref().map(|c| &c.key),
            #[cfg(feature = "remote")]
            Self::PairingPermissions { change, .. }
            | Self::LocalPairingPermissions { change, .. } => change.as_ref().map(|c| &c.key),
            #[cfg(feature = "remote")]
            Self::SourcePermissions(r) => r.change.as_ref().map(|c| &c.key),
            Self::Revoke { key, .. } => Some(key),
            _ => None,
        }
    }
    pub fn validate(&self) -> Result<()> {
        match self {
            #[cfg(feature = "remote")]
            Self::PairingLaunchPermissions { alias, change, .. } => {
                se_core::ops::remote::validate_alias(alias)?;
                check_rev(change.as_ref().and_then(|c| c.expected_revision), true)
            }
            #[cfg(feature = "remote")]
            Self::LaunchPermissions(r) => {
                check_rev(r.change.as_ref().and_then(|c| c.expected_revision), true)
            }
            #[cfg(feature = "remote")]
            Self::PairingPermissions { alias, change, .. } => {
                se_core::ops::remote::validate_alias(alias)?;
                check_rev(change.as_ref().and_then(|c| c.expected_revision), false)
            }
            #[cfg(feature = "remote")]
            Self::SourcePermissions(r) => {
                check_rev(r.change.as_ref().and_then(|c| c.expected_revision), false)
            }
            #[cfg(feature = "remote")]
            Self::LocalPairingPermissions { change, .. } => {
                check_rev(change.as_ref().and_then(|c| c.expected_revision), false)
            }
            Self::Disconnect { alias, .. } => se_core::ops::remote::validate_alias(alias),
            Self::Add {
                destination,
                alias,
                distribution,
                remote_home,
                #[cfg(feature = "remote")]
                prepared_image,
            } => {
                se_core::ops::remote::validate_alias(alias)?;
                if !distribution.to_local()?.is_absolute() {
                    return Err(SeError::invalid(
                        "native distribution",
                        "the calling CLI's absolute executable path",
                    ));
                }
                if let Some(path) = remote_home {
                    validate_remote_home(path)?;
                }
                #[cfg(feature = "remote")]
                {
                    prepared_image
                        .as_ref()
                        .map_or(Ok(()), ssh::PreparedImage::validate)?;
                    ssh::validate_destination(destination)?;
                }
                #[cfg(not(feature = "remote"))]
                let _ = destination;
                Ok(())
            }
            Self::PrepareAdd { destination, alias } => {
                se_core::ops::remote::validate_alias(alias)?;
                #[cfg(feature = "remote")]
                ssh::validate_destination(destination)?;
                #[cfg(not(feature = "remote"))]
                let _ = destination;
                Ok(())
            }
            Self::Grants { limit, .. } if !(1..=100).contains(limit) => {
                Err(SeError::invalid("machine session limit", "1..100"))
            }
            Self::Revoke {
                authority_revision, ..
            } if *authority_revision == 0 || *authority_revision > i64::MAX as u64 => Err(
                SeError::invalid("machine authority revision", "a current nonzero revision"),
            ),
            _ => Ok(()),
        }
    }
}
#[cfg(feature = "remote")]
pub(crate) struct OwnerCall {
    pub owner: auth::VerifiedLocalOwner,
    pub input: OwnerInput,
}

#[cfg(feature = "remote")]
fn check_rev(rev: Option<u64>, launch: bool) -> Result<()> {
    if rev.is_some_and(|r| r == 0 || r > i64::MAX as u64) {
        let (subject, expected) = if launch {
            (
                "launch permission revision",
                "its current nonzero revision, or absent for no consent",
            )
        } else {
            (
                "source permission revision",
                "its current nonzero revision, or absent for no override",
            )
        };
        return Err(SeError::invalid(subject, expected));
    }
    Ok(())
}

fn validate_remote_home(path: &str) -> Result<()> {
    if path.is_empty()
        || path.len() > 1024
        || path.bytes().any(|b| b == 0)
        || path.chars().any(char::is_control)
        || path.contains('"')
        || path.ends_with('\\')
        || path.contains("\\ ")
        || path.contains("\\\t")
    {
        return Err(SeError::invalid(
            "remote home",
            "a non-empty path without NUL, control characters, double quotes, or trailing/space-escaped backslashes (at most 1024 bytes)",
        ));
    }
    Ok(())
}
