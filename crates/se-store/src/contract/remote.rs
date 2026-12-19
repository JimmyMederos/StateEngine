//! Durable public authority facts. Machine credentials never enter the store.
use crate::contract::{Revision, StoreId};
use se_types::remote::{
    CredentialDigest, LaunchAccess, LaunchPreset, LaunchReview, RemoteAgentAddress,
    RemoteAttribution, RemoteDeviceId, RemoteGrantId, RemoteHostId, RemotePrincipalId, RemoteScope,
    RemoteSubject, RemoteTarget,
};
use se_types::{MessageId, SessionId};
use serde::{Deserialize, Serialize};

pub const GRANT_INACTIVITY_US: i64 = 30 * 24 * 60 * 60 * 1_000_000;
pub const LEASE_COALESCE_US: i64 = 24 * 60 * 60 * 1_000_000;
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantState {
    Active,
    Revoked,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantRecord {
    pub grant: RemoteGrantId,
    pub principal: RemotePrincipalId,
    pub device: RemoteDeviceId,
    pub credential_sha256: CredentialDigest,
    pub host: RemoteHostId,
    pub store: StoreId,
    pub subject: RemoteSubject,
    pub scope: RemoteScope,
    pub issued_at_us: i64,
    pub authority_revision: Revision,
    pub state: GrantState,
    pub last_use_at_us: i64,
    pub expires_at_us: i64,
    pub lease_revision: Revision,
}

/// Closed FULL security transitions; no generic configuration or SQL payload.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SecurityTransition {
    /// Protected native SSH bootstrap; machine authority is not an agent identity.
    Connect {
        grant: Box<GrantRecord>,
    },
    Renew {
        grant: RemoteGrantId,
        authority_revision: Revision,
        expected_lease_revision: Revision,
        proven_use_at_us: i64,
    },
    Revoke {
        grant: RemoteGrantId,
        expected: Revision,
    },
    LaunchPermission {
        change: LaunchPermissionChange,
    },
    /// Existing Owner credential rotation/restore calls this before accepting clients.
    RevokeAll,
    /// Independent of the disposable machine grant and provider session.
    SourcePermission {
        address: RemoteAgentAddress,
        allowed: bool,
        expected: Option<Revision>,
    },
    SourceObserved {
        attribution: Box<se_types::remote::RemoteAttribution>,
    },
    SourceRevokeIntent {
        address: RemoteAgentAddress,
        expected: Option<Revision>,
        key: se_types::IdempotencyKey,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourcePermission {
    pub address: RemoteAgentAddress,
    pub allowed: bool,
    pub revision: Revision,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceContact {
    pub address: RemoteAgentAddress,
    /// None retains the machine grant's existing permissions.
    pub permission: Option<SourcePermission>,
    pub pending_revocation: Option<se_types::IdempotencyKey>,
}

/// Stored beside the ordinary message in the same atomic transaction.
/// The source session is attribution only, never the target event's local session.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageAttribution {
    pub message: MessageId,
    pub principal: RemotePrincipalId,
    pub grant: RemoteGrantId,
    pub authority_revision: Revision,
    pub target: RemoteTarget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_session: Option<SessionId>,
    pub attribution: RemoteAttribution,
}

/// Separate consent keeps the machine grant's original verbs and targets intact.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchPermissionChange {
    pub grant: RemoteGrantId,
    pub target: RemoteTarget,
    pub allowed: bool,
    pub expected: Option<Revision>,
    /// The review the Owner was shown; an allow covers only this review.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewed: Option<LaunchReview>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchPermission {
    pub grant: RemoteGrantId,
    pub target: RemoteTarget,
    pub allowed: bool,
    pub revision: Revision,
    /// The review the current allow covers; absent for a revocation or for
    /// consent given before reviews were recorded, which needs a fresh allow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewed: Option<LaunchReview>,
}

/// What a remote launch was planned against, rechecked inside the writer's
/// transaction: the consented agent's review under this machine's current
/// configuration and, for an agent caller, the limits it launches within.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchBasis {
    pub review: LaunchReview,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child: Option<RemoteChild>,
    /// For a delegated worker: the worker's own review under this machine's
    /// current configuration, verified against its saved profile and bounded
    /// by the anchor's `review.access` inside the write transaction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_review: Option<LaunchReview>,
}

/// An agent on the source machine starts a remote child no broader than its
/// stamped ceiling and within this machine's `[delegation].max_preset`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteChild {
    pub ceiling: LaunchAccess,
    pub max_preset: Option<LaunchPreset>,
}

/// Native C1 proof that this actual remote caller admitted one local lifecycle.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchAttribution {
    pub target: RemoteTarget,
    pub expected_profile: Revision,
    pub session: SessionId,
    pub lifecycle: se_types::LifecycleId,
    pub attribution: RemoteAttribution,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<se_types::LaunchDetails>,
    /// For a delegated worker: the approved agent whose consent admits it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated_from: Option<RemoteTarget>,
    /// Required on every new launch; older records predate it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basis: Option<Box<LaunchBasis>>,
}

impl LaunchAttribution {
    /// The source Owner may stop any launch of this paired principal in the
    /// selected project. An agent needs the exact recorded source address.
    /// A new, independently verified session of that agent can retry its stop.
    pub fn may_be_stopped_by(&self, caller: &RemoteAttribution) -> bool {
        self.attribution.principal == caller.principal
            && caller.source.as_ref().is_none_or(|source| {
                self.attribution.source.as_ref().is_some_and(|origin| {
                    origin.host == source.host
                        && origin.project == source.project
                        && origin.agent == source.agent
                })
            })
    }
}

/// Immutable caller and launch selection carried to each fenced stop write.
pub struct RemoteStopAuthority {
    pub caller: RemoteAttribution,
    pub target: RemoteTarget,
    pub session: SessionId,
}

/// Native proof that this remote caller created one temporary worker under
/// the launch consent of `anchor`, in the same atomic batch as the worker.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegateAttribution {
    pub anchor: RemoteTarget,
    pub worker: se_types::AgentId,
    pub attribution: RemoteAttribution,
    /// The anchor's review under this machine's current configuration, which
    /// its Owner's consent must cover. Required on every new creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review: Option<LaunchReview>,
    /// The worker's resolved access under this machine's current configuration,
    /// bounded by the anchor's `review.access` inside the write transaction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_access: Option<LaunchAccess>,
}

mod mailbox;
mod position;
pub use mailbox::*;
pub use position::{position_from_payload, position_payload};
