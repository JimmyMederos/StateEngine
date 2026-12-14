//! Current protocol observation; none of these values is an execution sandbox.
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PendingApprovalView {
    pub approval_id: String,
    pub project_id: se_types::ProjectId,
    pub agent_id: se_types::AgentId,
    pub agent_name: String,
    pub provider: se_types::Provider,
    pub tool: String,
    pub summary: String,
    pub requested_at: String,
    pub requested_at_us: i64,
}
