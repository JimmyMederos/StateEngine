use super::{AgentRow, Named, NextStep, ProcessView, ProjectView};
use schemars::JsonSchema;
use se_types::{AgentId, EventId, Page, ProjectId, Read, SessionId};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SetupState {
    Configured,
    NotSetUp,
    Unreadable,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SetupView {
    pub state: SetupState,
    pub home: String,
    pub reason: Option<String>,
}
/// Whether the host samples its own CPU and memory; elsewhere both resource fields are omitted.
pub const HOST_SELF_ACCOUNTING: bool = cfg!(any(target_os = "linux", windows));
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ResourceSample {
    pub self_voluntary_switches: Option<u64>,
    pub self_involuntary_switches: Option<u64>,
    pub cpu_user_us: u64,
    pub cpu_system_us: u64,
    pub rss_bytes: u64,
    pub sampled_at: String,
    pub method: String,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum HostDetachment {
    WindowsBreakaway,
    WindowsBroker,
    UserManagerUnit,
    SessionOnly,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct RuntimeView {
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detachment: Option<HostDetachment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detachment_notice: Option<String>,
    pub host: Option<String>,
    pub process: Option<ProcessView>,
    pub generation: Option<u64>,
    pub endpoint: Option<String>,
    pub version: Option<String>,
    pub observed_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resources: Option<ResourceSample>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources_unavailable: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct RemovalView {
    pub project: Named<ProjectId>,
    pub root: String,
    pub removed_at: String,
    pub event_id: EventId,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PrincipalView {
    pub project: Named<ProjectId>,
    pub agent: Named<AgentId>,
    pub session_id: SessionId,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct InboxCounts {
    pub owner_unread: Option<u64>,
    pub self_unread: Option<u64>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct CaptureView {
    pub state: String,
    pub last_turn_at: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AtlasView {
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<se_types::code::IndexSummary>,
    /// History is unavailable until its cold-child cost gate is qualified.
    #[serde(default = "unavailable_history")]
    pub history: String,
}
fn unavailable_history() -> String {
    "unavailable".into()
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PendingFact {
    #[serde(flatten, default, deserialize_with = "PendingRecovery::optional")]
    pub recovery: Option<PendingRecovery>,
    pub what: String,
    pub since: Option<String>,
    pub detail: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PendingRecovery {
    pub session_id: SessionId,
    #[serde(flatten)]
    pub advice: super::RecoveryPending,
}
impl PendingRecovery {
    fn optional<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Self>, D::Error> {
        #[derive(Deserialize)]
        struct Fields {
            session_id: Option<SessionId>,
            #[serde(flatten)]
            advice: super::agent::RecoveryFields,
        }
        let fields = Fields::deserialize(deserializer)?;
        match (fields.session_id, fields.advice.decode()?) {
            (None, None) => Ok(None),
            (Some(session_id), Some(advice)) => Ok(Some(Self { session_id, advice })),
            _ => Err(serde::de::Error::custom(
                "expected a recovery session ID and advice together",
            )),
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ProjectSummary {
    pub id: ProjectId,
    pub name: String,
    pub root: Option<String>,
    pub agents_running: Option<u64>,
    pub agents_total: Option<u64>,
    pub owner_unread: Option<u64>,
    pub errors: Vec<se_types::ErrorBody>,
}
/// Chief of Staff status inside its rootless coordination home. Clearly
/// distinct from repository `ProjectSummary` rows and never part of `projects`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ChiefStatusSummary {
    #[serde(
        flatten,
        default,
        deserialize_with = "super::RecoveryPending::optional"
    )]
    pub recovery: Option<super::RecoveryPending>,
    pub home_id: ProjectId,
    pub agent_id: AgentId,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<se_types::Provider>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    pub owner_unread: Option<u64>,
    pub attached_projects: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<se_types::ErrorBody>,
}
/// What this build can do with the schema a store records.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SchemaCompatibility {
    Current,
    /// Readable now; `se up` of this build would upgrade it.
    MigrationRequired,
    /// Written by a newer build, so nothing but the version was read.
    Newer,
    /// Older than anything this build can read or upgrade.
    Unsupported,
    /// The home has no store, so there is no `schema_version`.
    Absent,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct StatusOutput {
    /// In-process intent retained across the host's planning boundary.
    #[serde(skip)]
    #[schemars(skip)]
    pub repository_request: Option<crate::ops::ProjectStatus>,
    pub scope: String,
    pub generated_at: String,
    pub version: String,
    /// The schema version the store records. Like the next two fields, only a
    /// `--read-only` status reports it; omitted when the home has no store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<u32>,
    /// The schema version this build writes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supported_schema_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_compatibility: Option<SchemaCompatibility>,
    pub setup: SetupView,
    pub runtime: RuntimeView,
    pub project: Read<ProjectView>,
    pub removal: Option<RemovalView>,
    pub principal: Option<PrincipalView>,
    pub agents: Option<Page<AgentRow>>,
    pub inbox: InboxCounts,
    pub capture: CaptureView,
    pub atlas: AtlasView,
    pub pending: Vec<PendingFact>,
    pub projects: Option<Page<ProjectSummary>>,
    /// Chief of Staff in its rootless coordination home when initialized
    /// (Owner view only). Never treated as a repository project.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chief: Option<ChiefStatusSummary>,
    /// For an agent caller, a summary of each other agent in its project. Only
    /// the summary fields exist on a peer row; absent for the owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peers: Option<Read<Vec<super::PeerRow>>>,
    pub next: NextStep,
}

#[cfg(test)]
mod recovery_tests {
    use super::*;

    #[test]
    fn pending_recovery_keeps_session_and_refuses_unknown_values()
    -> Result<(), Box<dyn std::error::Error>> {
        let id = SessionId::from_parts(1_700_000_000_000, [1; 10])?;
        let mut wire = serde_json::json!({
            "session_id": id, "what":"recovery", "detail":"diagnostic",
            "recovery_reason":"unknown", "recovery_actions_error":"inventory unavailable"
        });
        let fact: PendingFact = serde_json::from_value(wire.clone())?;
        let recovery = fact.recovery.ok_or("lost recovery")?;
        assert_eq!(recovery.session_id, id);
        assert!(recovery.advice.allowed_next_actions.is_none());
        wire["recovery_reason"] = serde_json::json!("future_reason");
        assert!(serde_json::from_value::<PendingFact>(wire.clone()).is_err());
        wire["recovery_reason"] = serde_json::json!("unknown");
        wire["recovery_actions_error"] = serde_json::Value::Null;
        wire["allowed_next_actions"] = serde_json::json!(["future_action"]);
        assert!(serde_json::from_value::<PendingFact>(wire).is_err());
        Ok(())
    }
}
