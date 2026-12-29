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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::stop_plan;
    use se_types::{Code, Detail, ErrorCommitted, StopConflictReason};

    fn sample_stop() -> Result<AgentStop> {
        Ok(AgentStop {
            target_agent_id: None,
            expected_session_id: None,
            if_idle: false,
            idempotency_key: IdempotencyKey::new("stop-key")?,
            owner_agent: Some("worker".into()),
            all: false,
            release: false,
        })
    }

    #[test]
    fn if_idle_serde_omits_false_and_schema_exposes_field() -> Result<()> {
        let default_stop = sample_stop()?;
        let wire = serde_json::to_value(&default_stop)
            .map_err(|e| SeError::invalid("serialize", &e.to_string()))?;
        assert!(
            wire.get("if_idle").is_none(),
            "false must omit field: {wire}"
        );
        let back: AgentStop = serde_json::from_value(wire)
            .map_err(|e| SeError::invalid("deserialize", &e.to_string()))?;
        assert!(!back.if_idle);

        let mut idle_stop = sample_stop()?;
        idle_stop.if_idle = true;
        let idle_wire = serde_json::to_value(&idle_stop)
            .map_err(|e| SeError::invalid("serialize", &e.to_string()))?;
        assert_eq!(idle_wire["if_idle"], true);
        let idle_back: AgentStop = serde_json::from_value(idle_wire)
            .map_err(|e| SeError::invalid("deserialize", &e.to_string()))?;
        assert!(idle_back.if_idle);

        let schema = serde_json::to_value(schemars::schema_for!(AgentStop))
            .map_err(|e| SeError::invalid("schema", &e.to_string()))?;
        assert!(
            schema["properties"].get("if_idle").is_some(),
            "schema missing if_idle: {schema}"
        );
        Ok(())
    }

    #[test]
    fn if_idle_validation_rejects_all_and_release() -> Result<()> {
        let mut single = sample_stop()?;
        single.if_idle = true;
        single.validate()?;

        let mut all_idle = sample_stop()?;
        all_idle.owner_agent = None;
        all_idle.all = true;
        all_idle.if_idle = true;
        assert!(all_idle.validate().is_err());

        let mut release_idle = sample_stop()?;
        release_idle.release = true;
        release_idle.if_idle = true;
        assert!(release_idle.validate().is_err());
        Ok(())
    }

    #[test]
    fn stop_conflict_builders_set_committed_no_and_structured_detail() -> Result<()> {
        let session = SessionId::from_parts(1_700_000_000_000, [0x33; 10])?;
        let busy =
            stop_plan::stop_at_work_conflict(Some(session.clone()), "active turn in progress");
        assert_eq!(busy.code(), Code::StateConflict);
        assert_eq!(busy.committed(), ErrorCommitted::No);
        let Detail::StateConflict(detail) = busy.body.detail() else {
            return Err(SeError::invalid("detail", "StateConflict"));
        };
        let conflict = detail
            .stop_conflict
            .as_deref()
            .ok_or_else(|| SeError::invalid("stop_conflict", "present"))?;
        assert_eq!(conflict.reason, StopConflictReason::AtWork);
        assert_eq!(conflict.session_id.as_ref(), Some(&session));

        let other =
            stop_plan::expected_session_conflict("different session", Some(session.clone()));
        assert_eq!(other.code(), Code::StateConflict);
        assert_eq!(other.committed(), ErrorCommitted::No);
        let Detail::StateConflict(detail) = other.body.detail() else {
            return Err(SeError::invalid("detail", "StateConflict"));
        };
        let conflict = detail
            .stop_conflict
            .as_deref()
            .ok_or_else(|| SeError::invalid("stop_conflict", "present"))?;
        assert_eq!(conflict.reason, StopConflictReason::AnotherSession);
        assert_eq!(conflict.session_id.as_ref(), Some(&session));
        Ok(())
    }
}
