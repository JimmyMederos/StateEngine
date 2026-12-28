//! Exact agent stop receipts. An empty diagnostic list is never an empty scope.
use super::{
    ProcessView,
    inputs::{Validate, bounded},
};
use schemars::JsonSchema;
use se_config::config_policy::Provider;
use se_types::{
    AgentId, EventId, IdempotencyKey, LaunchId, LifecycleId, Named, ProjectId, Result, SeError,
    SessionId,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentStop {
    pub target_agent_id: Option<AgentId>,
    /// Refuse the stop with `state-conflict` unless this exact session is the target's session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_session_id: Option<SessionId>,
    /// Refuse the stop with `state-conflict` unless the target session is currently idle.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub if_idle: bool,
    pub idempotency_key: IdempotencyKey,
    #[serde(skip)]
    #[schemars(skip)]
    pub owner_agent: Option<String>,
    #[serde(skip)]
    #[schemars(skip)]
    pub all: bool,
    #[serde(skip)]
    #[schemars(skip)]
    pub release: bool,
}
impl Validate for AgentStop {
    fn validate(&self) -> Result<()> {
        if let Some(value) = &self.owner_agent {
            bounded("agent selector", value, 512, false)?;
        }
        if self.all
            && (self.release
                || self.owner_agent.is_some()
                || self.target_agent_id.is_some()
                || self.expected_session_id.is_some()
                || self.if_idle)
        {
            return Err(SeError::invalid(
                "stop selection",
                "one target, or --all without --release, --expected-session or --if-idle",
            ));
        }
        if self.release && self.if_idle {
            return Err(SeError::invalid(
                "stop selection",
                "--if-idle cannot be combined with --release",
            ));
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct StopTarget {
    pub project: Named<ProjectId>,
    pub agent: Named<AgentId>,
    pub session_id: Option<SessionId>,
    pub launch_id: Option<LaunchId>,
    pub provider: Provider,
    pub process: Option<ProcessView>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct StopCapture {
    pub flushed: bool,
    pub last_event_id: Option<EventId>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct StopResume {
    pub state: String,
    pub reason: Option<String>,
    pub conversation_id: Option<String>,
    pub provider: Provider,
    pub model: Option<String>,
    pub command: String,
    pub argv: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct OwnershipRelease {
    pub lifecycle: LifecycleId,
    pub generation: u64,
    pub revision: u64,
    pub scope: String,
    pub remaining: Vec<ProcessView>,
    pub released_at: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct StopWitness {
    pub state: String,
    pub method: Option<String>,
    pub observed_at: Option<String>,
    pub detail: Option<String>,
}
/// Opens every note in `StopWitness::detail` about temporary agents that a
/// stopped agent had started, at any depth.
pub const DESCENDANTS_NOTE: &str = "temporary agents it started ";
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AgentStopResult {
    pub target: StopTarget,
    pub result: String,
    pub event_id: Option<EventId>,
    pub method: Option<String>,
    pub witness: StopWitness,
    pub population: String,
    pub population_reason: Option<String>,
    pub ownership_release: Option<OwnershipRelease>,
    pub remaining: Vec<ProcessView>,
    pub enumeration: String,
    /// Temporary agents this one started, at any depth, that were told to stop
    /// with it and still run.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remaining_descendants: Vec<se_types::Named<se_types::AgentId>>,
    pub capture: StopCapture,
    pub resume: StopResume,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct StopResult {
    pub idempotency_key: IdempotencyKey,
    pub receipt: String,
    pub scope: String,
    pub result: String,
    pub complete: bool,
    pub event_id: Option<EventId>,
    pub target: Option<StopTarget>,
    pub method: Option<String>,
    pub witness: Option<StopWitness>,
    pub population: Option<String>,
    pub population_reason: Option<String>,
    pub ownership_release: Option<OwnershipRelease>,
    pub remaining: Option<Vec<ProcessView>>,
    pub enumeration: Option<String>,
    /// As on each agent's own result.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remaining_descendants: Vec<se_types::Named<se_types::AgentId>>,
    pub capture: Option<StopCapture>,
    pub resume: Option<StopResume>,
    pub stops: Option<Vec<AgentStopResult>>,
}
