//! What waits for approval on a paired machine, and the Owner's answers to it.
//! Only the Owner's own device sends these; the destination refuses any agent.
use super::{RemoteAttribution, RemoteResponse, RemoteTarget, request::validate_targets};
use crate::{
    Result, SeError,
    approval::{FormResponse, PendingApprovalView, is_exact_approval_id, validate_approval_answer},
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Serialized size limit of one list. A connection queues at most 256 KiB for
/// its device, so the largest list leaves room for the replies beside it.
pub const REMOTE_APPROVAL_LIST_BYTES: usize = 128 * 1024;
/// The same for a compact list, which goes along with every agent list. A full
/// list holds half its room back for one whole request, so this other half fits
/// every approval that one shows.
pub const REMOTE_APPROVAL_COMPACT_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteApprovalList {
    /// Empty selects every agent this machine may list there.
    #[serde(default)]
    pub targets: Vec<RemoteTarget>,
    /// Leave out each approval's full request.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub compact: bool,
}
impl RemoteApprovalList {
    pub fn validate(&self) -> Result<()> {
        validate_targets(&self.targets, true)
    }

    pub fn max_bytes(&self) -> usize {
        if self.compact {
            REMOTE_APPROVAL_COMPACT_BYTES
        } else {
            REMOTE_APPROVAL_LIST_BYTES
        }
    }
}

/// The answer to exactly one listed approval of exactly one agent.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteApprovalDecide {
    pub target: RemoteTarget,
    pub approval_id: String,
    pub approve: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The `id` of one of the request's `options`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub option_id: Option<String>,
    /// The answers to a form, by field name; required to approve one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form_response: Option<FormResponse>,
}
impl RemoteApprovalDecide {
    pub fn validate(&self) -> Result<()> {
        if !is_exact_approval_id(&self.approval_id) {
            return Err(SeError::invalid(
                "remote approval ID",
                "an exact approval ID (`apr_` and 16 lowercase hex digits) from the remote approval list",
            ));
        }
        validate_approval_answer(
            self.reason.as_deref(),
            self.option_id.as_deref(),
            self.form_response.as_ref(),
        )
    }

    pub fn decision(&self) -> RemoteApprovalDecision {
        if self.approve {
            RemoteApprovalDecision::Approved
        } else {
            RemoteApprovalDecision::Denied
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteApprovalListBody {
    /// Oldest first.
    pub approvals: Vec<PendingApprovalView>,
    /// Listed approvals whose `request` did not fit in this reply.
    pub omitted_requests: u64,
    /// Newer approvals left out of this reply altogether.
    pub omitted_approvals: u64,
}
pub type RemoteApprovalListResult = RemoteResponse<RemoteApprovalListBody>;
impl RemoteApprovalListResult {
    pub const SCHEMA: &str = "stateengine.remote-approval-list/v1";
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RemoteApprovalDecision {
    Approved,
    Denied,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteApprovalDecideBody {
    /// The approval that was answered, without its full request.
    pub approval: PendingApprovalView,
    pub decision: RemoteApprovalDecision,
    pub attribution: RemoteAttribution,
}
pub type RemoteApprovalDecideResult = RemoteResponse<RemoteApprovalDecideBody>;
impl RemoteApprovalDecideResult {
    pub const SCHEMA: &str = "stateengine.remote-approval-decide/v1";
}

/// What waits on one listed agent, each without its full request.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteAgentApprovals {
    pub waiting: Vec<PendingApprovalView>,
    /// False when that machine had more than fit, so this agent may have others.
    pub complete: bool,
}
