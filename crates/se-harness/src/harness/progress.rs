//! Bounded, redacted turn observations. Silence is not evidence of failure.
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
    Failed,
    Authentication,
    RetryingAuthentication,
}
impl Progress {
    fn enter(&mut self, phase: Phase) {
        let now = Instant::now();
        if std::mem::discriminant(&self.phase) != std::mem::discriminant(&phase) {
            self.phase_started = Some(now);
        }
        self.phase = phase;
        self.last_event = Some(now);
    }
    pub fn offered(&mut self) {
        self.enter(Phase::Active);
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
    pub fn terminal(&mut self, status: &str, authentication: bool) {
        let phase = if authentication {
            Phase::Authentication
        } else {
            match status {
                "completed" => Phase::Completed,
                "interrupted" => Phase::Interrupted,
                _ => Phase::Failed,
            }
        };
        self.enter(phase);
    }
    pub fn view(&self, provider: &str) -> ProviderActivityView {
        let quiet = self.last_event.map(|at| at.elapsed());
        let waiting =
            quiet.filter(|age| matches!(self.phase, Phase::Active) && *age >= QUIET_BOUND);
        let (activity, detail, needs_help): (_, Cow<'static, str>, _) = match self.phase {
            Phase::Idle => ("idle", "No active provider turn has been observed.".into(), false),
            Phase::Active if let Some(age) = waiting => (
                "waiting",
                format!(
                    "Waiting for provider output; no event has been observed for {} seconds. Silence does not distinguish long-running work from a sign-in or provider service stall.",
                    age.as_secs()
                )
                .into(),
                true,
            ),
            Phase::Active => (
                "awaiting-provider",
                "An input offer or active turn was observed; waiting for the next provider event. Native process liveness does not prove a reply.".into(),
                false,
            ),
            Phase::Completed => (
                "turn-completed",
                "The provider completed a turn. Check saved history and requested files; this does not establish task success.".into(),
                false,
            ),
            Phase::Interrupted => (
                "interrupted",
                "The provider reported an interrupted turn.".into(),
                true,
            ),
            Phase::Failed => (
                "failed",
                "The provider turn or connection failed. Provider diagnostics are withheld.".into(),
                true,
            ),
            Phase::RetryingAuthentication => (
                "retrying-authentication",
                "The provider rejected authentication and is retrying; no later output has been observed.".into(),
                true,
            ),
            Phase::Authentication => (
                "authentication-required",
                "The provider rejected authentication for this turn.".into(),
                true,
            ),
        };
        let next_step = needs_help.then(|| {
            let (status, login) = if provider == "Claude" {
                ("claude auth status", "claude auth login")
            } else {
                ("codex login status", "codex login")
            };
            if waiting.is_some() {
                format!("Long-running turns such as reasoning, builds or tool calls can stay quiet and still finish on their own, so wait or read this agent's saved history before stopping it. If the silence continues, run `{status}` in your own terminal; if signed out or sign-in is pending, finish `{login}`, and check provider service availability if signed in.")
            } else if matches!(self.phase, Phase::Authentication | Phase::RetryingAuthentication) {
                format!("Complete or renew sign-in with `{login}` in your own terminal, or correct the provider API key if you use one. A cached `{status}` result does not prove the provider will accept that credential. Read this agent's saved history before retrying uncertain input.")
            } else {
                format!("Run `{status}` in your own terminal; if signed out or sign-in is pending, finish `{login}`. Check provider service availability if signed in. Read this agent's saved history before retrying uncertain input.")
            }
        });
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
}

/// Interpret only protocol-owned structured fields, never diagnostic text.
pub(super) fn codex_authentication(error: &serde_json::Value) -> bool {
    error
        .get("codexErrorInfo")
        .and_then(serde_json::Value::as_object)
        .is_some_and(|info| {
            [
                "httpConnectionFailed",
                "responseStreamDisconnected",
                "responseStreamConnectionFailed",
            ]
            .iter()
            .any(|kind| {
                info.get(*kind)
                    .and_then(|value| value.get("httpStatusCode"))
                    .and_then(serde_json::Value::as_u64)
                    == Some(401)
            })
        })
}
