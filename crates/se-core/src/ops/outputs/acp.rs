//! Current protocol observation, and the tool calls it paused for the Owner;
//! none of these values is an execution sandbox.
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AcpRuntimeView {
    pub activity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase_started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub silent_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr_warning: Option<AcpStderrWarning>,
    pub mode: Option<String>,
    pub last_permission_refusal: Option<String>,
    pub provisional_reply: Option<AcpReplyPreview>,
    pub failure: Option<se_types::ErrorBody>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AcpStderrWarning {
    pub category: String,
    pub summary: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AcpReplyPreview {
    pub text: String,
    pub total_bytes: u64,
    pub omitted_bytes: u64,
}

/// A tool request as its harness sent it, with credentials replaced by
/// `[REDACTED]` and terminal controls escaped.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RedactedToolRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The working folder the request names; absent when it names none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// Why the saved permission profile paused this call for the Owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_reason: Option<String>,
    /// Paths the workspace check flagged as outside the workspace or not verifiable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prioritized_targets: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locations: Option<Value>,
    /// The tool's complete input object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_input: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<Value>,
    /// The answers the harness offers; empty for one that takes only a yes or a no.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<ApprovalOption>,
    /// Every other field of the request, under its original name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, Value>,
    /// Whether any credential-shaped value was replaced.
    #[serde(default)]
    pub redacted: bool,
    /// JSON pointers into this request to every value or name with a replaced
    /// part, sorted. A parent stands for all it holds when they are too many.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redacted_paths: Vec<String>,
    /// Whether any value or name held terminal controls, now escaped as visible
    /// text. The same text sent literally leaves this false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub terminal_escaped: bool,
    /// JSON pointers to the fields the request itself left empty, shown here
    /// from the harness's latest update for the same call.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub from_earlier_update: Vec<String>,
    /// Everything shortened, left out or disputed; empty when the request is complete.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub omitted: Vec<RequestOmission>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RequestOmission {
    /// JSON pointer into the request, or `*` for the omissions past the list's own limit.
    pub field: String,
    /// Bytes left out; absent when the harness itself did not send the value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    /// Set when nothing was cut and the field is unreliable for another reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<OmissionReason>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OmissionReason {
    /// An earlier update for the same call says something else. The request's
    /// own value is shown; the other one is in `metadata` as `earlier.<field>`.
    EarlierUpdateDiffers,
}

/// One answer a harness offers for its request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApprovalOption {
    /// Names this answer in a decision.
    pub id: String,
    pub name: String,
    pub kind: ApprovalOptionKind,
}

/// What an offered answer does, and for how long.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalOptionKind {
    AllowOnce,
    /// Also changes what the harness asks about from then on.
    AllowAlways,
    RejectOnce,
    /// Also changes what the harness asks about from then on.
    RejectAlways,
}

/// How long a yes lasts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalGrantScope {
    /// This one request.
    Once,
    /// Every call until the agent's current turn ends.
    Turn,
}

/// What a yes hands over.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalGrantKind {
    ToolCall,
    Permissions,
}

/// What approving a request grants, and for how long.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApprovalGrant {
    pub kind: ApprovalGrantKind,
    pub scope: ApprovalGrantScope,
}

impl ApprovalGrant {
    pub const ONE_CALL: Self = Self {
        kind: ApprovalGrantKind::ToolCall,
        scope: ApprovalGrantScope::Once,
    };
    pub const PERMISSIONS_FOR_TURN: Self = Self {
        kind: ApprovalGrantKind::Permissions,
        scope: ApprovalGrantScope::Turn,
    };
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PendingApprovalView {
    pub approval_id: String,
    pub project_id: se_types::ProjectId,
    pub agent_id: se_types::AgentId,
    pub agent_name: String,
    pub provider: se_types::Provider,
    pub tool: String,
    pub summary: String,
    /// True only when `summary` shows every non-empty field of the request whole.
    #[serde(default)]
    pub summary_complete: bool,
    /// The full redacted request. Only the approval list carries it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<RedactedToolRequest>,
    /// True only when `request` is present and nothing in it was shortened.
    #[serde(default)]
    pub request_complete: bool,
    /// What a yes grants and for how long; absent only from hosts that predate it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<ApprovalGrant>,
    pub requested_at: String,
    pub requested_at_us: i64,
}

impl PendingApprovalView {
    /// This approval without its request, for replies that carry many rows.
    pub fn compact(&self) -> Self {
        Self {
            approval_id: self.approval_id.clone(),
            project_id: self.project_id.clone(),
            agent_id: self.agent_id.clone(),
            agent_name: self.agent_name.clone(),
            provider: self.provider,
            tool: self.tool.clone(),
            summary: self.summary.clone(),
            summary_complete: self.summary_complete,
            request: None,
            request_complete: false,
            grant: self.grant,
            requested_at: self.requested_at.clone(),
            requested_at_us: self.requested_at_us,
        }
    }
}
