use super::ProcessView;
use schemars::JsonSchema;
use se_config::config_policy::Provider;
use se_types::{AgentId, Read, SessionId};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryNextAction {
    Stop,
    ForcedLaunch,
}

/// The current session control gate, independent of the human remedy.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RecoveryPending {
    pub recovery_reason: se_types::RecoveryPendingReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_next_actions: Option<Vec<RecoveryNextAction>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_actions_error: Option<String>,
}

// Serde's flattened Option treats any decoding error as absence. Read each
// optional key explicitly so an unfamiliar wire value is a typed error.
#[derive(Deserialize)]
pub(super) struct RecoveryFields {
    recovery_reason: Option<se_types::RecoveryPendingReason>,
    allowed_next_actions: Option<Vec<RecoveryNextAction>>,
    recovery_actions_error: Option<String>,
}

impl RecoveryFields {
    pub(super) fn decode<E: serde::de::Error>(self) -> Result<Option<RecoveryPending>, E> {
        match (
            self.recovery_reason,
            self.allowed_next_actions,
            self.recovery_actions_error,
        ) {
            (None, None, None) => Ok(None),
            (Some(reason), Some(actions), None) => {
                Ok(Some(RecoveryPending::new(reason, Ok(actions))))
            }
            (Some(reason), None, Some(error)) => Ok(Some(RecoveryPending::new(reason, Err(error)))),
            _ => Err(E::custom(
                "expected a recovery reason and either actions or an inventory error",
            )),
        }
    }
}

impl RecoveryPending {
    pub fn new(
        recovery_reason: se_types::RecoveryPendingReason,
        actions: Result<Vec<RecoveryNextAction>, String>,
    ) -> Self {
        let (allowed_next_actions, recovery_actions_error) = match actions {
            Ok(actions) => (Some(actions), None),
            Err(error) => (None, Some(error)),
        };
        Self {
            recovery_reason,
            allowed_next_actions,
            recovery_actions_error,
        }
    }

    pub(super) fn optional<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Self>, D::Error> {
        RecoveryFields::deserialize(deserializer)?.decode()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SessionView {
    #[serde(flatten, default, deserialize_with = "RecoveryPending::optional")]
    pub recovery: Option<RecoveryPending>,
    pub state: String,
    /// Immutable session projection state, separate from current native life.
    pub recorded_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_reason: Option<String>,
    #[serde(default = "unobserved_session_process")]
    pub process_state: Read<String>,
    #[serde(default = "unobserved_session_process")]
    pub liveness: Read<String>,
    #[serde(flatten, default)]
    pub transcript: crate::ops::transcript::View,
    pub session_id: Option<SessionId>,
    pub launch_id: Option<se_types::LaunchId>,
    pub surface: Option<String>,
    pub process: Option<ProcessView>,
    pub since: Option<String>,
    pub observed_at: Option<String>,
    pub containment: Option<String>,
    pub containment_cause: Option<String>,
    /// Launch-time permission profile active for the live running session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission_profile: Option<Read<String>>,
}
fn unobserved_session_process() -> Read<String> {
    Read::Unknown {
        what: "No native session-process observation accompanied this read".into(),
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ConversationView {
    pub id: Option<String>,
    pub state: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ResumeCommand {
    #[serde(flatten, default, deserialize_with = "RecoveryPending::optional")]
    pub recovery: Option<RecoveryPending>,
    pub ready: bool,
    pub mode: String,
    pub reason: Option<String>,
    pub command: Option<String>,
    pub argv: Option<Vec<String>>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AgentRow {
    #[serde(default, skip_serializing_if = "se_types::ProviderSettings::is_empty")]
    pub provider_settings: se_types::ProviderSettings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_policy_notice: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acp_runtime: Option<Read<super::AcpRuntimeView>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_activity: Option<Read<ProviderActivityView>>,
    /// How full the live conversation's context window is, from the provider's
    /// own token reports. Set only by the runtime that owns the session: absent
    /// when it holds no live session, unknown until the provider reports usage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<Read<ContextWindowView>>,
    /// The Codex login this agent's shared app-server uses now; a login replaced
    /// while agents run is followed, so this names the current one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codex_login: Option<Read<CodexLoginView>>,
    pub id: AgentId,
    pub name: String,
    pub role: Option<String>,
    pub provider: Provider,
    pub model: Option<String>,
    pub profile: String,
    pub session: SessionView,
    pub conversation: ConversationView,
    pub resume: ResumeCommand,
    pub unread: Option<u64>,
    pub last_activity_at: Option<String>,
    /// What the agent is doing, derived from observed facts; absent on rows
    /// no status read has settled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<AgentStateView>,
    /// The agent's own short working note, saved without notifying anyone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_note: Option<Read<WorkingNoteView>>,
    /// Bounded preview of the latest captured assistant reply in the current
    /// session (`Read::Absent` after a newer user turn; `Read::Unreadable` if
    /// erased or oversized). Populated on authorized reads even when the agent
    /// is not idle; text renderers display it only while `state == "idle"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reply: Option<Read<LastReplyView>>,
    /// Processes the agent keeps running beside its provider, such as a build
    /// or test it started in the background. Own row only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background: Option<Read<BackgroundView>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(alias = "secode_binding")]
    pub grapt_binding: Option<Read<super::GraptBindingView>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(alias = "secode_runtime")]
    pub grapt_runtime: Option<Read<super::GraptRuntimeView>>,
    /// External seat eligibility and live/revoked/expired status for this agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_seat: Option<ExternalSeatView>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ephemeral: bool,
    /// Set for a temporary external agent: how many idle seconds, with no
    /// live session, pass before StateEngine retires it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_ttl_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub retired: bool,
    /// Set when the Owner moved this agent to another data home: it no longer
    /// runs or changes here, and only its history is left to read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moved: Option<crate::ops::agent_transfer::AgentMovedView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    /// The managed or external session that created this agent; absent when
    /// the Owner did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator_session_id: Option<SessionId>,
    /// Live tool approval requests currently paused awaiting Owner action.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_approvals: Vec<super::PendingApprovalView>,
    /// Process-local cursor resuming after this row in its page's read pin.
    #[serde(skip)]
    pub resume_after: Option<se_types::Cursor>,
}
/// External seat status, session identity, expiry, and revocation.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ExternalSeatView {
    pub eligible: bool,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_generation: Option<u64>,
    /// `busy` or `idle`, as the seat's client last reported its turn; `idle`
    /// before its first report. Only the host holding the seat's live
    /// connection knows it, so it is absent everywhere else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_reason: Option<String>,
}

/// Which Codex login serves an agent. Identifiers only; never a credential.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct CodexLoginView {
    /// The login's Codex home folder.
    pub home: String,
    /// The account the login is signed in to, when the login records one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
}
/// An agent's state, derived from facts StateEngine observes, never from the
/// agent's own label.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AgentStateView {
    /// `working`, `attention`, `blocked`, `idle`, `running` (alive, turn not
    /// observed), `turn-unreadable`, `starting`, `stopping`, `stopped` or
    /// `unreachable`.
    pub state: String,
    /// When the state began, when StateEngine can say.
    pub since: Option<String>,
    pub elapsed_seconds: Option<u64>,
    /// The agent's latest question that has no reply yet.
    pub waiting_on: Option<WaitingOnView>,
    /// Work the agent handed to named agents that none of them has answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review: Option<ReviewWaitView>,
}
/// A shared work handoff still waiting on its addressees. It comes from
/// StateEngine's own messages; pull-request, merge and check states are not
/// observed.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ReviewWaitView {
    pub message_id: se_types::MessageId,
    pub to: Vec<String>,
    pub handed_at: String,
    /// The recorded time `handed_at` shows, in Unix microseconds.
    pub handed_at_us: i64,
    /// The handoff's first line, such as the pull request it names.
    pub summary: String,
    /// Stored records the handoff refers to.
    pub refs: Vec<String>,
}
/// What another agent in the same project may see of a peer: its identity,
/// derived state and working note. No session, provider, resume, mail or
/// unread field exists here, so none can be shown.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PeerRow {
    pub id: AgentId,
    pub name: String,
    pub role: Option<String>,
    pub provider: Provider,
    pub state: Option<AgentStateView>,
    pub working_note: Option<Read<WorkingNoteView>>,
}
/// The agent's own processes other than its provider and StateEngine's
/// connection to it. Only the program name is shown, never its arguments.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct BackgroundView {
    pub processes: u32,
    /// The longest-running one: its program name and start.
    pub oldest: Option<BackgroundProcessView>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct BackgroundProcessView {
    pub command: String,
    pub started_at: String,
    /// The recorded time `started_at` shows, in Unix microseconds.
    pub started_at_us: i64,
}
/// The first line of an agent's working state, for a status row.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct WorkingNoteView {
    pub text: String,
    /// True when the row shows only part of the saved note.
    pub truncated: bool,
    pub saved_at: String,
}
/// Concise single-line preview of an agent's latest captured assistant reply,
/// used to distinguish an idle agent waiting on a user answer from one that
/// finished. `truncated` is true only when this preview line itself was clipped.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct LastReplyView {
    pub text: String,
    pub truncated: bool,
    pub ends_with_question: bool,
    pub saved_at: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct WaitingOnView {
    pub message_id: se_types::MessageId,
    pub to: String,
    pub asked_at: String,
    /// The recorded time `asked_at` shows, in Unix microseconds.
    pub asked_at_us: i64,
}
/// A retained provider turn observation, not native liveness or task success.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ProviderActivityView {
    pub activity: String,
    pub detail: String,
    pub quiet_seconds: Option<u64>,
    /// When this activity began, such as the start of an active turn, and how
    /// long ago that was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase_started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase_seconds: Option<u64>,
    pub next_step: Option<String>,
    /// While mail waits for the configured wake interval, when it may next
    /// wake this agent. The mail itself is already delivered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mail_paced_until: Option<String>,
}
/// How full an agent's context window is, as its provider last reported it.
/// A size nobody reported stays unknown; it is never guessed from the model.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ContextWindowView {
    /// Tokens in the conversation's context at the provider's latest report.
    pub used_tokens: u64,
    /// The window size, when the provider reported one or the agent's saved
    /// `context_window` setting names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window_tokens: Option<u64>,
    /// `used_tokens` as a percentage of the window, to one decimal place. It is
    /// not capped, so a provider that counts its reply as well can pass 100.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fill_percent: Option<f64>,
    /// `provider` or `configured`: where the window size came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_source: Option<String>,
    /// When the provider reported this usage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at: Option<String>,
}

/// Starts the reason a published turn gives for an unknown context size.
pub(crate) const UNREPORTED_COUNTS: &str = "The latest published turn did not report ";

impl AgentRow {
    /// A runtime's live reading wins. What a harness published for this session
    /// stands in, also as the reason its size is unknown, only while the
    /// runtime has no reading of its own.
    pub fn merge_context(&mut self, live: Read<ContextWindowView>) {
        let published = match &self.context {
            Some(Read::Present { .. }) => true,
            Some(Read::Unknown { what }) => what.starts_with(UNREPORTED_COUNTS),
            Some(Read::Absent { .. } | Read::Unreadable { .. }) | None => false,
        };
        if !published || matches!(live, Read::Present { .. }) {
            self.context = Some(live);
        }
    }
}

impl ContextWindowView {
    /// A provider-reported size wins over the saved setting, because it is the
    /// window the provider applied. A zero size is treated as unreported.
    pub fn new(
        used_tokens: u64,
        provider_window: Option<u64>,
        configured_window: Option<u64>,
        observed_at: Option<std::time::SystemTime>,
    ) -> Self {
        let provider = provider_window.filter(|size| *size > 0);
        let configured = configured_window.filter(|size| *size > 0);
        let (context_window_tokens, window_source) = match (provider, configured) {
            (Some(size), _) => (Some(size), Some("provider")),
            (None, Some(size)) => (Some(size), Some("configured")),
            (None, None) => (None, None),
        };
        let fill_percent = context_window_tokens
            .map(|size| (used_tokens as f64 * 1000.0 / size as f64).round() / 10.0);
        let observed_at = observed_at.and_then(|at| {
            let micros = at.duration_since(std::time::UNIX_EPOCH).ok()?.as_micros();
            se_types::format_timestamp(i64::try_from(micros).ok()?).ok()
        });
        Self {
            used_tokens,
            context_window_tokens,
            fill_percent,
            window_source: window_source.map(str::to_owned),
            observed_at,
        }
    }
}
/// Single-agent readback reuses the status/list row without flattening Read.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AgentStatusOutput {
    pub agent: Read<AgentRow>,
}
/// Stable cause codes shared by launch receipts and saved-session readback.
pub fn containment_cause_code(cause: &se_store::ContainmentCause) -> &'static str {
    match cause {
        se_store::ContainmentCause::NoUserManager => "no-user-manager",
        se_store::ContainmentCause::NoDelegation => "no-delegation",
        se_store::ContainmentCause::CgroupV2Absent => "cgroup-v2-absent",
        se_store::ContainmentCause::CgroupUnreadable => "cgroup-unreadable",
        se_store::ContainmentCause::ScopeCreateFailed => "scope-create-failed",
    }
}

/// Shared plain explanation of the stable containment code.
pub fn containment_cause_description(code: &str) -> &str {
    match code {
        "no-user-manager" => "No user service manager is available for containment.",
        "no-delegation" => {
            "This process backend has not established a delegated containment scope for this agent."
        }
        "cgroup-v2-absent" => "The OS does not provide cgroup v2 containment.",
        "cgroup-unreadable" => "The OS containment configuration cannot be read.",
        "scope-create-failed" => "The OS could not create the containment scope.",
        other => other,
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::*;

    #[test]
    fn unknown_recovery_values_are_not_absence() -> Result<(), serde_json::Error> {
        let mut value = serde_json::to_value(crate::ops::unobserved_session())?;
        value["recovery_reason"] = serde_json::json!("new_reason");
        value["allowed_next_actions"] = serde_json::json!(["stop"]);
        assert!(serde_json::from_value::<SessionView>(value.clone()).is_err());
        value["recovery_reason"] = serde_json::json!("unknown");
        value["allowed_next_actions"] = serde_json::json!(["new_action"]);
        assert!(serde_json::from_value::<SessionView>(value).is_err());
        Ok(())
    }

    #[test]
    fn older_and_current_session_rows_round_trip() -> Result<(), serde_json::Error> {
        let mut session = crate::ops::unobserved_session();
        let old = serde_json::to_value(&session)?;
        assert!(old.get("recovery_reason").is_none());
        assert!(old.get("allowed_next_actions").is_none());
        let decoded: SessionView = serde_json::from_value(old)?;
        assert!(decoded.recovery.is_none());

        session.state = "recovery-pending".into();
        session.recovery = Some(RecoveryPending {
            recovery_reason: se_types::RecoveryPendingReason::Unknown,
            allowed_next_actions: Some(vec![]),
            recovery_actions_error: None,
        });
        let wire = serde_json::to_value(&session)?;
        assert_eq!(wire["recovery_reason"], "unknown");
        assert_eq!(wire["allowed_next_actions"], serde_json::json!([]));
        let decoded: SessionView = serde_json::from_value(wire)?;
        assert_eq!(decoded.recovery, session.recovery);
        Ok(())
    }
}
