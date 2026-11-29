use crate::ops::{MessageRow, WorkingStateValue, inputs::Validate};
use schemars::JsonSchema;
use se_types::{AgentId, Cursor, Named, Page, ProjectId, Read, Result, SeError, SessionId, Window};
use serde::{Deserialize, Serialize};
pub const DEFAULT_BYTES: u32 = 8192;
pub const MAX_BYTES: u32 = 1048576;
pub(super) const DEFAULT_RESUME_LIMIT: u16 = 3;
pub(super) const DEFAULT_TAIL_REASON: &str = "default turn preview limit";
fn default_resume_limit() -> u16 {
    DEFAULT_RESUME_LIMIT
}
pub fn default_limit() -> u16 {
    20
}
pub fn default_bytes() -> u32 {
    DEFAULT_BYTES
}
// Linked session context includes the provider envelope and assembled input.
// Preserve that separate wire contract; compact CLI/MCP resume uses 8 KiB.
pub fn default_context_bytes() -> u32 {
    32768
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Resume {
    /// Native observations participate in packet fitting; callers cannot supply them.
    #[serde(skip)]
    #[schemars(skip)]
    pub source_failure: Option<se_types::ErrorBody>,
    #[serde(default = "default_resume_limit")]
    pub limit: u16,
    #[serde(default)]
    pub since: Option<Cursor>,
    #[serde(default = "default_bytes")]
    pub byte_budget: u32,
    #[serde(skip)]
    #[schemars(skip)]
    pub preview_agent: Option<AgentId>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SessionContextRequest {
    /// Native observations participate in packet fitting; callers cannot supply them.
    #[serde(skip)]
    #[schemars(skip)]
    pub source_failure: Option<se_types::ErrorBody>,
    #[serde(default = "default_limit")]
    pub limit: u16,
    #[serde(default)]
    pub since: Option<Cursor>,
    #[serde(default = "default_context_bytes")]
    pub byte_budget: u32,
}
fn bytes(value: u32) -> Result<()> {
    if !(1024..=MAX_BYTES).contains(&value) {
        return Err(SeError::invalid("byte_budget", "1024..1048576 UTF-8 bytes"));
    }
    Ok(())
}
impl Validate for Resume {
    fn validate(&self) -> Result<()> {
        if !(1..=100).contains(&self.limit) {
            return Err(SeError::invalid("limit", "1..100"));
        }
        bytes(self.byte_budget)
    }
}
impl Validate for SessionContextRequest {
    fn validate(&self) -> Result<()> {
        if !(1..=100).contains(&self.limit) {
            return Err(SeError::invalid("limit", "1..100"));
        }
        bytes(self.byte_budget)
    }
}
impl Resume {
    pub fn validate(&self) -> Result<()> {
        Validate::validate(self)
    }
}
impl SessionContextRequest {
    pub fn validate(&self) -> Result<()> {
        Validate::validate(self)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ContinuityPrincipal {
    pub project: Named<ProjectId>,
    pub agent: Named<AgentId>,
    pub session_id: Option<SessionId>,
    pub preview: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct Budget {
    pub limit_bytes: u32,
    pub used_bytes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct RequiredRead {
    pub kind: String,
    pub id: String,
    pub why: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct RecentTurn {
    pub event_id: se_types::EventId,
    pub at: String,
    pub role: String,
    pub preview: String,
    pub complete: bool,
    pub bytes: u64,
    pub command: String,
    pub argv: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct Omission {
    pub section: String,
    pub count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    pub reason: String,
    pub tool: String,
    pub command: String,
    pub argv: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ContinuityWorkingState {
    #[serde(flatten)]
    pub value: WorkingStateValue,
    pub complete: bool,
    pub bytes: u64,
    /// Whether saved work changed since the caller's `since` cursor. Always
    /// serialized: `true` or `false` is a witnessed comparison, and `null` is
    /// the unknown answer, never a silent omission. `changed_why` then names
    /// which fact was missing, so "unknown" cannot read as "unchanged".
    pub changed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_why: Option<String>,
    pub command: Option<String>,
    pub argv: Option<Vec<String>>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ResumeOutput {
    pub schema_version: u8,
    pub resume_status: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub assignments: Vec<se_types::code::AssignmentLink>,
    #[serde(default)]
    pub more_assignments: bool,
    #[serde(default)]
    pub captain: Option<se_types::ActorRef>,
    /// Other seats with an active session recorded in this store.
    #[serde(default)]
    pub active_peers: Option<u64>,
    pub principal: ContinuityPrincipal,
    pub generated_at: String,
    pub since: Option<Cursor>,
    pub complete: bool,
    pub budget: Budget,
    pub working_state: Read<ContinuityWorkingState>,
    pub unread: Page<MessageRow>,
    pub required_reads: Vec<RequiredRead>,
    pub recent_turns: Vec<RecentTurn>,
    #[serde(flatten, default)]
    pub transcript: crate::ops::transcript::View,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_changes: Option<Vec<se_types::code::ResumeChange>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_status: Option<se_types::code::ResumeCodeStatus>,
    /// Where things live and which assignments this agent holds; absent
    /// when no Atlas host attached it or no room was left for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orientation: Option<se_types::code::Orientation>,
    pub omissions: Vec<Omission>,
    pub attention: Vec<String>,
    pub cursor: Cursor,
}
impl ResumeOutput {
    pub fn exit_code(&self) -> u8 {
        // A healthy owner preview can succeed with a bounded history tail.
        let default_tail = self
            .omissions
            .iter()
            .any(|item| item.reason == DEFAULT_TAIL_REASON);
        let preview_turn_budget_only = self.principal.preview
            && self.unread.window().complete()
            && !self.more_assignments
            && !self.omissions.is_empty()
            && self.omissions.iter().all(|item| {
                (matches!(
                    (item.section.as_str(), item.reason.as_str()),
                    (
                        "recent_turns",
                        "packet byte budget" | "byte budget" | DEFAULT_TAIL_REASON
                    )
                ) || (default_tail
                    && item.section == "recent_turn_content"
                    && item.reason == "UTF-8 content preview"))
                    && item.count.is_some_and(|count| count > 0)
            });
        if self.resume_status == "integrity_blocked"
            || (!self.complete && !preview_turn_budget_only)
        {
            2
        } else {
            0
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ContextDisplayIdentity {
    pub agent_id: AgentId,
    pub display_name: Option<String>,
    pub role: Option<String>,
    pub neutral: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ContinuitySummary {
    pub rows: u64,
    pub latest_ts: Option<String>,
}
/// Retains the existing SE Code decoder's field names and contract literal.
/// Its complete model input is assembled from the same read set as Resume.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SessionContextOutput {
    pub schema_version: u8,
    pub contract: String,
    pub packet_id: String,
    pub project_id: ProjectId,
    pub agent_id: AgentId,
    pub session_id: SessionId,
    pub source_cli: String,
    pub generated_at: String,
    pub identity: ContextDisplayIdentity,
    pub harness: String,
    pub model: Option<String>,
    pub conversation: String,
    pub assembled_model_input: String,
    pub byte_size: u64,
    pub truncated: bool,
    pub continuity: Window,
    pub continuity_summary: ContinuitySummary,
    pub warnings: Vec<String>,
    pub failures: Vec<se_types::ErrorBody>,
    pub cursor: Cursor,
}
