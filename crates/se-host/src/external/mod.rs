//! Owner-approved external seat claims, fenced leases, and blocking mail wait.
//! Wire types compile without the `listener` feature so IPC clients can speak
//! the closed external seat protocol cleanly.
pub use se_types::approval::{FormResponse, is_exact_approval_id};
use se_types::remote::{RemoteApprovalDecide, RemoteApprovalList};
use se_types::{AgentId, Generation, MessageId, NativePath, ProjectId, Result, SeError, SessionId};
use serde::{Deserialize, Serialize};

#[cfg(feature = "listener")]
pub(crate) mod activity;
#[cfg(feature = "listener")]
pub(crate) mod commit;
#[cfg(feature = "listener")]
pub(crate) mod dispatch;
#[cfg(feature = "listener")]
pub(crate) mod lifecycle;
#[cfg(feature = "listener")]
pub(crate) mod reconcile;
#[cfg(feature = "listener")]
pub(crate) mod registry;
#[cfg(feature = "listener")]
pub(crate) mod wait;

#[cfg(feature = "listener")]
pub(crate) use registry::{
    ActiveLease, ClaimApprovalDelivery, ExternalRegistry, PendingClaimHandle, SeatWatch,
};

/// The reason recorded when a seat ends because its host is shutting down.
/// A running bridge reads it to tell a host stop from an Owner revoke.
pub const HOST_SHUTDOWN_REASON: &str = se_core::external_seat::HOST_REPLACED;
/// The reason recorded when a seat from an exited host generation is retired.
pub const HOST_GENERATION_EXITED_REASON: &str = se_core::external_seat::HOST_REPLACED;

/// Dedicated credential purpose for owner-approved external seats.
/// Separate from `session` (managed CLI/IPC) and `http` (managed loopback MCP).
pub const EXTERNAL_SESSION_CAPABILITY: &str = "external_session";

/// Closed Phase 1 scope identifier bound into every pending claim.
pub const EXTERNAL_SEAT_SCOPE: &str = "external-seat-v1";

/// Default pending claim lifetime before automatic expiry (5 minutes).
pub const CLAIM_TTL_SECS: u64 = 300;

/// Default external seat lease lifetime (8 hours).
pub const EXTERNAL_LEASE_TTL_SECS: u64 = 8 * 60 * 60;

/// Maximum blocking wait timeout accepted by `se msg wait` (5 minutes).
pub const MAX_WAIT_TIMEOUT_MS: u64 = 300_000;

/// Default blocking wait timeout when omitted (25 seconds).
pub const DEFAULT_WAIT_TIMEOUT_MS: u64 = 25_000;

/// Handshake payload presented by a dedicated stdio MCP bridge (`se mcp --as <name>`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalClaimBootstrap {
    pub project: Option<ProjectId>,
    pub cwd: NativePath,
    pub agent: String,
    pub connection_nonce: [u8; 32],
}

impl ExternalClaimBootstrap {
    pub fn validate(&self) -> Result<()> {
        if self.agent.is_empty() || self.agent.len() > 64 {
            return Err(SeError::invalid(
                "external seat agent",
                "a nonempty agent name or ID of at most 64 characters",
            ));
        }
        if self.connection_nonce == [0; 32] {
            return Err(SeError::invalid(
                "external seat nonce",
                "a fresh nonzero 32-byte connection nonce",
            ));
        }
        Ok(())
    }
}

/// Closed native IPC request family for external seat lifecycle and wait.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExternalRequest {
    /// Bridge reads back the pending claim ID opened by its `ExternalClaim` handshake.
    ClaimOpen,
    /// Bridge parks on its own native connection awaiting out-of-band Owner approval.
    ClaimWait { claim_id: String },
    /// Owner lists pending claims and active external seat leases.
    List { project: Option<ProjectId> },
    /// Owner approves a pending claim once, minting the external seat atomically.
    Approve { claim_id: String },
    /// Owner approves an exact pending claim ID, or else the one pending claim
    /// open for an agent name or ID.
    ApproveTarget {
        project: Option<ProjectId>,
        target: String,
    },
    /// Owner revokes an active external seat by agent name/ID (or exact session).
    Revoke {
        project: Option<ProjectId>,
        agent: String,
    },
    /// Separate authenticated blocking mail wait reusing the host's recipient-scoped registry.
    MailWait {
        project: Option<ProjectId>,
        agent: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<SessionId>,
        after: Option<String>,
        timeout_ms: Option<u64>,
    },
    /// An external seat's runner reports its agent's turn state, so a waiting
    /// `MailWait` holds mail while the agent is busy.
    SessionActivity {
        project: Option<ProjectId>,
        agent: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<SessionId>,
        state: ActivityState,
    },
    /// Owner lists live pending tool-approval requests across running agents.
    ToolApprovalList { project: Option<ProjectId> },
    /// Owner approves or denies a pending tool-approval request by `apr_...` ID
    /// or, unless `exact_id` is set, unambiguous agent name/ID.
    ToolApprovalDecide {
        project: Option<ProjectId>,
        target: String,
        approve: bool,
        reason: Option<String>,
        /// Left off the wire when false, which hosts that predate it require.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        exact_id: bool,
        /// The `id` of one of the request's `options` to answer with. Left off
        /// the wire when absent, for hosts that predate it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        option_id: Option<String>,
        /// The answers to a form, by field name; required to approve one. Left
        /// off the wire when absent, for hosts that predate it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        form_response: Option<FormResponse>,
    },
    /// Owner lists what waits for approval on one paired machine, by the name
    /// it was added under.
    RemoteApprovalList {
        host: String,
        request: RemoteApprovalList,
    },
    /// Owner answers one of those, by its exact ID.
    RemoteApprovalDecide {
        host: String,
        request: Box<RemoteApprovalDecide>,
    },
}

/// Turn state an external seat's runner reports for its agent.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityState {
    Busy,
    Idle,
}
#[cfg(feature = "listener")]
impl ActivityState {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Busy => "busy",
            Self::Idle => "idle",
        }
    }
}

impl ExternalRequest {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::ClaimOpen => Ok(()),
            Self::ClaimWait { claim_id } | Self::Approve { claim_id } => {
                validate_claim_id(claim_id)
            }
            Self::List { .. } => Ok(()),
            Self::ApproveTarget { target, .. } => {
                if target.is_empty() || target.len() > 80 {
                    return Err(SeError::invalid(
                        "external approve target",
                        "a pending claim ID or an agent name or ID",
                    ));
                }
                Ok(())
            }
            Self::Revoke { agent, .. } => {
                if agent.is_empty() || agent.len() > 64 {
                    return Err(SeError::invalid(
                        "external revoke target",
                        "a nonempty agent name or ID",
                    ));
                }
                Ok(())
            }
            Self::SessionActivity { agent, .. } => validate_seat_selector(agent.as_deref()),
            Self::ToolApprovalList { .. } => Ok(()),
            Self::RemoteApprovalList { host, request } => {
                se_core::ops::remote::validate_alias(host)?;
                request.validate()
            }
            Self::RemoteApprovalDecide { host, request } => {
                se_core::ops::remote::validate_alias(host)?;
                request.validate()
            }
            Self::ToolApprovalDecide {
                target,
                reason,
                exact_id,
                option_id,
                form_response,
                ..
            } => {
                if *exact_id && !is_exact_approval_id(target) {
                    return Err(not_an_exact_approval_id());
                }
                if target.is_empty() || target.len() > 128 || target.chars().any(char::is_control) {
                    return Err(SeError::invalid(
                        "approval target",
                        "a pending `apr_...` ID or an agent name/ID without control characters",
                    ));
                }
                se_types::approval::validate_approval_answer(
                    reason.as_deref(),
                    option_id.as_deref(),
                    form_response.as_ref(),
                )
            }
            Self::MailWait {
                agent,
                after,
                timeout_ms,
                ..
            } => {
                validate_seat_selector(agent.as_deref())?;
                if let Some(after) = after
                    && (after.is_empty() || after.len() > 512)
                {
                    return Err(SeError::invalid("mail wait cursor", "a bounded cursor"));
                }
                if let Some(ms) = timeout_ms
                    && (*ms == 0 || *ms > MAX_WAIT_TIMEOUT_MS)
                {
                    return Err(SeError::invalid(
                        "mail wait timeout",
                        "a timeout between 1ms and 300000ms",
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Refusal for a seat whose external lease is no longer active.
#[cfg(feature = "listener")]
pub(crate) fn inactive_seat() -> SeError {
    SeError::invalid(
        "external seat",
        "an active unexpired external seat for this agent; it was revoked, expired, or disconnected. Approve its bridge's new claim with `se external approve <agent>`, or restart the bridge (`se mcp --stdio --as <agent>`) as the Owner outside every agent tree",
    )
}

fn validate_seat_selector(agent: Option<&str>) -> Result<()> {
    if let Some(agent) = agent
        && (agent.is_empty() || agent.len() > 64)
    {
        return Err(SeError::invalid(
            "external seat agent",
            "a nonempty agent name or ID",
        ));
    }
    Ok(())
}

pub(crate) fn not_an_exact_approval_id() -> SeError {
    SeError::invalid(
        "approval ID",
        "an exact approval ID (`apr_` and 16 lowercase hex digits), because `exact_id` is set",
    )
}

pub fn validate_claim_id(claim_id: &str) -> Result<()> {
    if !claim_id.starts_with("claim_")
        || claim_id.len() < 14
        || claim_id.len() > 80
        || !claim_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(SeError::invalid(
            "external claim ID",
            "a valid `claim_<hex>` identifier from `se external list`",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingClaimView {
    pub claim_id: String,
    pub project_id: ProjectId,
    pub agent_id: AgentId,
    pub agent_name: String,
    pub scope: String,
    pub peer_pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_executable: Option<String>,
    #[serde(default)]
    pub peer_image_sha256: String,
    pub host_generation: Generation,
    pub expires_at_us: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ActiveExternalLeaseView {
    pub project_id: ProjectId,
    pub agent_id: AgentId,
    pub agent_name: String,
    pub session_id: SessionId,
    pub lease_generation: u64,
    pub peer_pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_executable: Option<String>,
    #[serde(default)]
    pub peer_image_sha256: String,
    pub host_generation: Generation,
    pub expires_at_us: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExternalListOutput {
    pub pending_claims: Vec<PendingClaimView>,
    pub active_leases: Vec<ActiveExternalLeaseView>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExternalClaimOpenOutput {
    pub claim_id: String,
    pub project_id: ProjectId,
    pub agent_id: AgentId,
    pub agent_name: String,
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_executable: Option<String>,
    #[serde(default)]
    pub peer_image_sha256: String,
    pub expires_at_us: i64,
}

/// Delivered exclusively over the waiting bridge's verified native IPC channel.
/// Never written to stdout, logs, prompts, argv, env, or repo settings.
#[derive(Clone, Serialize, Deserialize)]
pub struct ExternalClaimApproved {
    pub project_id: ProjectId,
    pub agent_id: AgentId,
    pub agent_name: String,
    pub session_id: SessionId,
    pub lease_generation: u64,
    pub expires_at_us: i64,
    pub capability: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExternalApproveOutput {
    pub claim_id: String,
    pub project_id: ProjectId,
    pub agent_id: AgentId,
    pub agent_name: String,
    pub session_id: SessionId,
    pub lease_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_executable: Option<String>,
    #[serde(default)]
    pub peer_image_sha256: String,
    pub expires_at_us: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExternalRevokeOutput {
    pub project_id: ProjectId,
    pub agent_id: AgentId,
    pub session_id: SessionId,
    pub lease_generation: Option<u64>,
    pub revoked: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExternalMailWaitOutput {
    pub status: String,
    /// Absent when the Owner waits as a seat that has no live session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    pub ids: Vec<MessageId>,
    pub cursor: se_types::Cursor,
    pub complete: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExternalSessionActivityOutput {
    pub project_id: ProjectId,
    pub agent_id: AgentId,
    pub session_id: SessionId,
    pub state: ActivityState,
    /// True when an `idle` report ended a busy turn, so the next wait decides
    /// from live unread mail.
    pub turn_ended: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ToolApprovalListOutput {
    /// Oldest first.
    pub approvals: Vec<se_core::ops::PendingApprovalView>,
    /// Listed approvals whose `request` did not fit in this reply.
    #[serde(default)]
    pub omitted_requests: u64,
    /// Newer approvals left out of this reply altogether.
    #[serde(default)]
    pub omitted_approvals: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ToolApprovalDecideOutput {
    pub approval: se_core::ops::PendingApprovalView,
    pub decision: String,
}
