//! Bounded, redacted turn observations. Silence is not evidence of failure.
use super::failure_class::{self, FailureCategory};
use se_core::ops::ProviderActivityView;
use std::borrow::Cow;
use std::time::{Duration, Instant};

const QUIET_BOUND: Duration = Duration::from_secs(30);
#[derive(Default)]
pub struct Progress {
    phase: Phase,
    last_event: Option<Instant>,
    /// When the current phase began; events within an active turn keep it.
    phase_started: Option<Instant>,
}
#[derive(Default)]
enum Phase {
    #[default]
    Idle,
    Active,
    Completed,
    Interrupted,
    Failed(FailureCategory),
    RetryingAuthentication,
}
impl Progress {
    fn enter(&mut self, phase: Phase) {
        let now = Instant::now();
        let same_phase = match (&self.phase, &phase) {
            (Phase::Failed(left), Phase::Failed(right)) => left == right,
            _ => std::mem::discriminant(&self.phase) == std::mem::discriminant(&phase),
        };
        if !same_phase {
            self.phase_started = Some(now);
        }
        self.phase = phase;
        self.last_event = Some(now);
    }
    pub fn offered(&mut self) {
        self.enter(Phase::Active);
    }
    pub fn is_at_work(&self) -> bool {
        matches!(self.phase, Phase::Active | Phase::RetryingAuthentication)
    }
    pub fn event(&mut self) {
        if matches!(self.phase, Phase::Active | Phase::RetryingAuthentication) {
            self.enter(Phase::Active);
        }
    }
    /// Output only a running turn produces. A provider can start a turn
    /// without our input, such as when its background task finishes, so this
    /// marks the turn active even after the previous one ended.
    pub fn turn_output(&mut self) {
        self.enter(Phase::Active);
    }
    pub fn retrying_authentication(&mut self) {
        self.enter(Phase::RetryingAuthentication);
    }
    pub fn terminal_with(&mut self, status: &str, category: FailureCategory) {
        let phase = match status {
            "completed" => Phase::Completed,
            "interrupted" => Phase::Interrupted,
            _ => Phase::Failed(category),
        };
        self.enter(phase);
    }
    pub fn view(&self, provider: &str) -> ProviderActivityView {
        let quiet = self.last_event.map(|at| at.elapsed());
        let waiting =
            quiet.filter(|age| matches!(self.phase, Phase::Active) && *age >= QUIET_BOUND);
        let (activity, detail, next_step) = self.describe(provider, waiting);
        ProviderActivityView {
            activity: activity.into(),
            detail: detail.into_owned(),
            quiet_seconds: quiet.map(|age| age.as_secs()),
            phase_started_at: self.phase_started.and_then(|at| {
                let wall = std::time::SystemTime::now().checked_sub(at.elapsed())?;
                let micros = wall.duration_since(std::time::UNIX_EPOCH).ok()?.as_micros();
                se_types::format_timestamp(i64::try_from(micros).ok()?).ok()
            }),
            phase_seconds: self.phase_started.map(|at| at.elapsed().as_secs()),
            mail_paced_until: None,
            next_step,
        }
    }

    fn describe(
        &self,
        provider: &str,
        waiting: Option<Duration>,
    ) -> (&'static str, Cow<'static, str>, Option<String>) {
        match self.phase {
            Phase::Idle => ("idle", "No active provider turn has been observed.".into(), None),
            Phase::Active if let Some(age) = waiting => {
                let (status, login) = auth_commands(provider);
                (
                    "waiting",
                    format!(
                        "Waiting for provider output; no event has been observed for {} seconds. Silence does not distinguish long-running work from a sign-in or provider service stall.",
                        age.as_secs()
                    )
                    .into(),
                    Some(format!(
                        "Long-running turns such as reasoning, builds or tool calls can stay quiet and still finish on their own, so wait or read this agent's saved history before stopping it. If the silence continues, run `{status}` in your own terminal; if signed out or sign-in is pending, finish `{login}`, and check provider service availability if signed in."
                    )),
                )
            }
            Phase::Active => (
                "awaiting-provider",
                "Turn in progress; waiting for the next provider event.".into(),
                None,
            ),
            Phase::Completed => (
                "turn-completed",
                "The provider completed a turn. Check saved history and requested files; this does not establish task success.".into(),
                None,
            ),
            Phase::Interrupted => (
                "interrupted",
                "The provider reported an interrupted turn.".into(),
                Some("Read this agent's saved history before retrying or continuing.".into()),
            ),
            Phase::RetryingAuthentication => (
                "retrying-authentication",
                "The provider rejected authentication and is retrying; no later output has been observed.".into(),
                Some(FailureCategory::Authentication.next_step(provider)),
            ),
            Phase::Failed(category) => {
                let (activity, detail) = failed_copy(category);
                (activity, detail.into(), Some(category.next_step(provider)))
            }
        }
    }
}

fn auth_commands(provider: &str) -> (&'static str, &'static str) {
    if provider == "Claude" {
        ("claude auth status", "claude auth login")
    } else {
        ("codex login status", "codex login")
    }
}

fn failed_copy(category: FailureCategory) -> (&'static str, &'static str) {
    match category {
        FailureCategory::UsageLimit => (
            "usage-limit",
            "The provider rejected this turn because the account reached its usage, quota, or rate limit.",
        ),
        FailureCategory::Authentication => (
            "authentication-required",
            "The provider rejected authentication or sign-in for this turn.",
        ),
        FailureCategory::ContextWindow => (
            "context-limit",
            "The provider rejected this turn because the conversation exceeded the model's context window.",
        ),
        FailureCategory::ModelUnavailable => (
            "failed",
            "The provider rejected the configured model for this turn.",
        ),
        FailureCategory::MissingBinary => (
            "failed",
            "The configured provider or harness executable could not be found or started.",
        ),
        FailureCategory::ServiceUnavailable => (
            "failed",
            "The provider service was unavailable or the connection dropped during this turn.",
        ),
        FailureCategory::ProtocolError => (
            "failed",
            "The provider or harness reported a protocol handshake or RPC error.",
        ),
        FailureCategory::General => (
            "failed",
            "The provider turn or connection failed (raw provider output redacted to protect credentials).",
        ),
    }
}

/// Classify a Codex error object into a sanitized failure category.
pub(super) fn classify_codex_error(error: &serde_json::Value) -> FailureCategory {
    failure_class::classify_codex_error(error)
}
