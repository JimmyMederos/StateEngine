//! Typed launch input and owned coordinator plan. No native resource, secret or
//! actor can be reconstructed from an operation DTO.
use super::{
    ProcessView, ResumeCommand,
    inputs::{Validate, bounded},
};
use schemars::JsonSchema;
use se_config::config_policy::{Provider, ResolvedProfile};
use se_types::{
    AgentId, EventId, IdempotencyKey, LaunchId, LifecycleId, Named, NativePath, ProjectId,
    ProviderSessionId, Read, Result, SessionId,
};
use serde::{Deserialize, Serialize};
mod pending;
pub use pending::{LaunchPending, LaunchPendingState, LaunchReply};

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentLaunch {
    pub target_agent_id: Option<AgentId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume: Option<se_types::ResumeSelection>,
    pub model: Option<String>,
    pub task: Option<String>,
    #[serde(default = "headless")]
    pub detach: bool,
    /// Explicit consent to stop the existing managed lifecycle and its jobs.
    #[serde(
        default,
        rename = "force",
        alias = "override_live",
        skip_serializing_if = "no_override"
    )]
    pub override_live: bool,
    /// Optional selection returned by the confirmation inventory. A changed
    /// target must be inspected again instead of stopping a newer session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub force_selection: Option<ForceSelection>,
    /// Refuse the launch with `state-conflict` unless the saved agent's harness matches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_harness: Option<String>,
    /// Refuse the launch with `state-conflict` unless the saved agent's model matches (`""` matches no saved model override).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_model: Option<String>,
    /// Refuse the launch with `state-conflict` unless the saved agent's permission profile matches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_profile: Option<String>,
    pub idempotency_key: IdempotencyKey,
    /// Only the core's decoded CLI selection layer supplies these values.
    #[serde(skip)]
    #[schemars(skip)]
    pub owner_agent: Option<String>,
    #[serde(skip)]
    #[schemars(skip)]
    pub owner_provider: Option<Provider>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ForceSelection {
    pub lifecycles: Vec<LifecycleId>,
    pub sessions: Vec<SessionId>,
}

/// A live external seat holds this agent.
fn live_external_seat(control: &se_store::ControlTarget) -> bool {
    control.sessions.iter().any(|head| {
        matches!(
            head.current.body,
            se_store::EventBody::SessionPrepared { .. }
                | se_store::EventBody::SessionActivated { .. }
        ) && matches!(
            &head.original.as_deref().unwrap_or(&head.current).body,
            se_store::EventBody::SessionPrepared {
                surface: Some(se_store::SessionSurface::External),
                ..
            }
        )
    })
}

/// The same inventory decides which launch requires explicit confirmation
/// and whether force can replace the selected sessions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TakeoverGate {
    NoWork,
    ExternalSeat,
    RetrySetup,
    Confirmation,
}

pub fn takeover_gate(control: &se_store::ControlTarget) -> TakeoverGate {
    if control.processes.is_empty() && control.sessions.is_empty() {
        TakeoverGate::NoWork
    } else if live_external_seat(control) {
        TakeoverGate::ExternalSeat
    } else if matches!(&control.latest_session, Read::Present { value } if retryable_attended_setup(value))
    {
        TakeoverGate::RetrySetup
    } else {
        TakeoverGate::Confirmation
    }
}

fn headless() -> bool {
    true
}
fn no_override(value: &bool) -> bool {
    !value
}
fn expected_setting_conflict(op: &str, field: &str, reason: &str) -> se_types::SeError {
    se_types::SeError::new(se_types::Detail::StateConflict(
        se_types::details::StateConflict {
            subject: format!("{op} ({field})"),
            reason: reason.into(),
            next_step: "Inspect the agent with `agent.show` or `agent.list` to review its current harness, model, and profile before retrying.".into(),
            stop_conflict: None,
        },
    ))
    .with_committed(se_types::ErrorCommitted::No)
}

/// Shared optimistic-concurrency check for saved harness, model, and permission
/// profile preconditions (used by both `agent.launch` and `agent.configure`).
pub(crate) fn check_expected_profile_settings(
    op: &str,
    expected_harness: Option<&str>,
    expected_model: Option<&str>,
    expected_profile: Option<&str>,
    profile: &se_store::Profile,
    provider: Provider,
    configuration: &se_config::config_policy::ConfigFile,
) -> Result<()> {
    if let Some(expected) = expected_harness {
        let matches = match crate::harness_selection::resolve(configuration, None, Some(expected)) {
            Ok(binding) => binding.provider == provider && binding.harness == profile.harness,
            Err(_) => {
                if let Some(expected_provider) =
                    Provider::from_id(expected).filter(|p| p.registration().selectable)
                {
                    expected_provider == provider && profile.harness.is_none()
                } else {
                    provider == Provider::Acp && profile.harness.as_deref() == Some(expected)
                }
            }
        };
        if !matches {
            return Err(expected_setting_conflict(
                op,
                "expected_harness",
                "the saved agent's harness differs from expected_harness",
            ));
        }
    }
    if let Some(expected) = expected_model {
        let matches = if expected.is_empty() {
            profile.model.is_none()
        } else {
            profile.model.as_deref() == Some(expected)
        };
        if !matches {
            return Err(expected_setting_conflict(
                op,
                "expected_model",
                "the saved agent's model differs from expected_model",
            ));
        }
    }
    if let Some(expected) = expected_profile
        && profile.named_profile != expected
    {
        return Err(expected_setting_conflict(
            op,
            "expected_profile",
            "the saved agent's permission profile differs from expected_profile",
        ));
    }
    Ok(())
}
pub use se_store::{
    ATTENDED_RECONNECT_FAILED, ATTENDED_SETUP_EXPIRED, expired_attended_setup,
    retryable_attended_setup,
};
impl AgentLaunch {
    pub fn fresh(&self) -> bool {
        !se_types::ResumeSelection::requested(self.resume.as_ref())
    }
    /// A busy target is inventoried before this launch-mode refusal. The host
    /// rechecks it before any preflight or native replacement can take effect.
    pub fn require_launch_mode(&self, provider: se_store::Provider) -> Result<()> {
        if matches!(
            provider,
            se_store::Provider::Grapt | se_store::Provider::Acp
        ) && !self.detach
        {
            return Err(se_types::SeError::invalid(
                "protocol launch mode",
                "headless launch with --detach, or --force for a forced headless relaunch",
            ));
        }
        Ok(())
    }

    /// Enforce optimistic-concurrency settings preconditions against the saved agent profile.
    pub(crate) fn check_expected_settings(
        &self,
        profile: &se_store::Profile,
        provider: Provider,
        configuration: &se_config::config_policy::ConfigFile,
    ) -> Result<()> {
        check_expected_profile_settings(
            "agent.launch",
            self.expected_harness.as_deref(),
            self.expected_model.as_deref(),
            self.expected_profile.as_deref(),
            profile,
            provider,
            configuration,
        )
    }

    /// Route syntax is not request identity: CLI selectors and MCP IDs bind to
    /// the same admitted agent. Keep every other caller argument unchanged.
    pub fn intent(&self, selected: &AgentId) -> Result<serde_json::Value> {
        let mut value = serde_json::to_value(self)
            .map_err(|e| crate::scope::unreadable("launch intent", &e.to_string()))?;
        value["target_agent_id"] = serde_json::json!(selected);
        value["selected_agent"] = serde_json::json!(selected);
        // Explicit false and omission make the same fresh request, including
        // a CLI retry printed for a pending MCP launch.
        if self.fresh()
            && let Some(object) = value.as_object_mut()
        {
            let _ = object.remove("resume");
        }
        Ok(value)
    }
}
/// Local agent delegation mode for a planned launch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LaunchDelegation {
    None,
    /// Project captain launching an Owner-authored permanent seat.
    OwnerSeat,
    /// Ordinary local agent delegation (subject to `[delegation].allow`).
    Local,
}

impl LaunchPlan {
    pub fn delegation(&self) -> LaunchDelegation {
        self.delegation
    }
    /// Preserve the preflight decision when replanning after a forced stop.
    pub fn prepare_replacement(
        &mut self,
        original: &Self,
        fallback: Option<Read<ProviderSessionId>>,
        new_conversation: bool,
    ) -> Result<()> {
        if original.agent.id != self.agent.id {
            return Err(se_types::SeError::invalid(
                "takeover target",
                "the selected agent identity changed during takeover; inspect and retry",
            ));
        }
        if original.profile != self.profile || original.resolved != self.resolved {
            return Err(se_types::SeError::invalid(
                "takeover profile",
                "the saved launch profile changed during takeover; retry with its current profile",
            ));
        }
        self.remote = original.remote.clone();
        if new_conversation {
            self.start_new_conversation("Forced relaunch preserved the previous history and starts a new conversation because the previous service was forcibly retired or final capture remained unavailable.".into());
        } else if let Some(Read::Absent { checked }) = fallback {
            self.start_new_conversation(checked);
        }
        Ok(())
    }

    /// Retain self-launch authority only for the replacement session.
    pub fn successor_admission(&self, mut admission: se_store::Admission) -> se_store::Admission {
        if matches!(&admission.actor, se_store::Actor::Agent(agent) if agent == &self.agent.id) {
            admission.session = Some(self.session.clone());
        }
        admission
    }

    pub fn details(&self) -> se_types::LaunchDetails {
        se_types::LaunchDetails {
            provider: self.profile.provider.into(),
            model: self
                .input
                .model
                .clone()
                .or_else(|| self.profile.model.clone()),
            permission_profile: self.resolved.name.clone(),
            permission: match self.resolved.sandbox {
                se_config::config_policy::EffectiveSandbox::ReadOnly => "read-only",
                se_config::config_policy::EffectiveSandbox::WorkspaceWrite => "workspace-write",
                se_config::config_policy::EffectiveSandbox::Bypass => "bypass",
            }
            .into(),
            network: self.resolved.network,
            resumed: matches!(self.conversation, Read::Present { .. }),
            conversation: self.conversation.clone(),
            mail_notifications: Read::Unknown {
                what: "launch preparation has not connected the provider".into(),
            },
        }
    }
    pub fn start_new_conversation(&mut self, reason: String) {
        self.conversation = Read::Absent {
            checked: reason.clone(),
        };
        self.saved_conversation_age = Read::Absent { checked: reason };
    }
}
impl Validate for AgentLaunch {
    fn validate(&self) -> Result<()> {
        if let Some(selection) = &self.force_selection
            && (!self.override_live
                || selection.lifecycles.len() > 4096
                || selection.sessions.len() > 4096)
        {
            return Err(se_types::SeError::invalid(
                "force selection",
                "a bounded confirmation selection supplied with force",
            ));
        }
        if let Some(value) = &self.model {
            bounded("model", value, 256, false)?;
        }
        if let Some(value) = &self.task {
            bounded("task", value, 16 * 1024, true)?;
        }
        if let Some(value) = &self.expected_harness {
            se_config::config_policy::harness::validate_name(value)?;
        }
        if let Some(value) = &self.expected_model {
            bounded("expected_model", value, 256, true)?;
            if value.chars().any(char::is_control) {
                return Err(se_types::SeError::invalid(
                    "expected_model",
                    "model name without control characters",
                ));
            }
        }
        if let Some(value) = &self.expected_profile {
            bounded("expected_profile", value, 64, false)?;
            if value.chars().any(char::is_control) {
                return Err(se_types::SeError::invalid(
                    "expected_profile",
                    "profile name without control characters",
                ));
            }
        }
        if let Some(value) = &self.owner_agent {
            bounded("agent selector", value, 512, false)?;
        }
        Ok(())
    }
}
/// Where a launched agent works.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LaunchWorkspace {
    /// The project's registered repository root.
    Repository,
    /// The Chief of Staff in its coordination home, working in the data
    /// home's private coordination folder.
    CoordinationHome,
}
/// Finite admitted metadata, consumed by the host after its planning snapshot
/// closes. The coordinator never substitutes a different target or profile.
/// Whether a planned workspace launch may write to Git metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GitWriteAccess {
    ReadOnly,
    Allow,
}
impl GitWriteAccess {
    pub const fn allowed(self) -> bool {
        matches!(self, Self::Allow)
    }
}
#[derive(Clone)]
pub struct LaunchPlan {
    pub(crate) delegated: Option<se_store::DelegatedWrite>,
    pub delegation: LaunchDelegation,
    /// Native authenticated origin; never supplied by a local operation DTO.
    pub remote: Option<se_types::remote::RemoteAttribution>,
    /// A remote delegated worker's anchor, whose consent admits this start.
    pub delegated_from: Option<se_types::remote::RemoteTarget>,
    /// What a remote launch was planned against, for the writer to recheck.
    pub remote_basis: Option<se_store::remote::LaunchBasis>,
    /// The anchor's saved profile for a remote delegated worker, so launch
    /// policy fences re-resolve the anchor under the live configuration lock.
    pub remote_anchor_profile: Option<se_store::Profile>,
    pub input: AgentLaunch,
    pub project: Named<ProjectId>,
    pub owner: se_types::HumanId,
    pub agent: Named<AgentId>,
    /// Saved agent role included in the start instructions of every managed start.
    pub role: Option<String>,
    pub cwd: NativePath,
    pub workspace: LaunchWorkspace,
    pub profile: se_store::Profile,
    pub resolved: ResolvedProfile,
    pub git_write: GitWriteAccess,
    pub conversation: Read<ProviderSessionId>,
    pub saved_conversation_age: Read<SavedConversationAge>,
    pub capture: bool,
    pub ephemeral_one_shot: bool,
    pub control: se_store::ControlTarget,
    pub moved_from_roots: Vec<NativePath>,
    pub seed: EventId,
    pub replayed: bool,
    pub session: SessionId,
    pub lifecycle: LifecycleId,
}
/// Age of the saved session selected for this conversation, not an inferred
/// provider conversation creation time. Measured when the launch is planned.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SavedConversationAge {
    pub session_started_at: String,
    pub age_seconds: Read<u64>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct LaunchResult {
    #[serde(default = "se_types::LaunchDetails::unobserved_mail")]
    pub mail_notifications: Read<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_policy_notice: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(alias = "secode_binding")]
    pub grapt_binding: Option<Read<super::GraptBindingView>>,
    pub idempotency_key: IdempotencyKey,
    pub event_id: EventId,
    pub launch_id: LaunchId,
    pub lifecycle_id: LifecycleId,
    pub project: Named<ProjectId>,
    pub agent: Named<AgentId>,
    pub session_id: SessionId,
    pub provider: Provider,
    pub model: Option<String>,
    pub permission_profile: ResolvedProfile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_preset: Option<se_config::config_policy::Preset>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    pub conversation_id: ProviderSessionId,
    pub resumed: bool,
    pub saved_conversation_age: Read<SavedConversationAge>,
    pub state: String,
    pub surface: String,
    pub process: ProcessView,
    pub containment: String,
    pub containment_cause: Option<String>,
    pub resume: ResumeCommand,
    pub replies: Option<super::AgentCommand>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub takeover: Option<TakeoverReport>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct TakeoverReport {
    pub previous_session: SessionId,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub previous_sessions: Vec<SessionId>,
    #[serde(default, skip_serializing_if = "no_override")]
    pub new_conversation: bool,
    pub scope: String,
    /// An unavailable diagnostic inventory is not an observation of zero jobs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inventory_failure: Option<String>,
    /// Externally owned services whose jobs were not stopped by this operation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_services: Vec<String>,
    /// Jobs observed before stop and separately observed no longer executing
    /// afterward. Later spawns are not individually listed by this receipt.
    pub jobs_stopped: Vec<TakeoverJob>,
    /// Observed descendants still live outside the stopped native scope.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jobs_remaining: Vec<TakeoverJob>,
    /// Recorded jobs whose individual post-stop observation was unreadable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jobs_unproved: Vec<TakeoverJob>,
    pub witness: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct TakeoverJob {
    pub pid: u32,
    pub command: String,
}
