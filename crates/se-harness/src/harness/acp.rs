//! Configured ACP executables use the same native launch lifecycle as stock harnesses.
use super::*;
use crate::acp::{CapturedMessage, Connection, PermissionPolicy, Session, WorkspaceAccess};
use crate::harness::binding::{AdapterBinding, Observation, StopPolicy};
use se_config::config_policy::{ConfigFile, Provider, ResolvedProfile};
use se_types::{Result, SeError};
use serde_json::json;
use std::sync::{
    Arc, Mutex, RwLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
mod capture;
pub use capture::Item;
mod environment;
mod mail;

pub struct AcpHarness {
    io: Arc<dyn ProviderIoPlatform>,
    configuration: RwLock<ConfigFile>,
    se_executable: std::path::PathBuf,
    home: std::path::PathBuf,
    mcp_port: u16,
}
pub struct Binding {
    pub session: Arc<Session>,
    pub identity: SessionIdentity,
    initial: Mutex<Option<(String, String)>>,
    incarnation: Mutex<Option<Vec<u8>>>,
    capture_offset: AtomicU64,
    flushed_active: Mutex<Option<(String, usize)>>,
    failure_reported: AtomicBool,
    interrupted_captured: AtomicBool,
    interrupted_prefix: Mutex<Option<(String, String, String)>>,
    cwd: String,
}
impl Binding {
    pub fn runtime_view(&self) -> Result<se_core::ops::AcpRuntimeView> {
        let observed = self.session.observe()?;
        let phase_started_at = observed.phase_started.and_then(|at| {
            let wall = std::time::SystemTime::now().checked_sub(at.elapsed())?;
            let micros = wall.duration_since(std::time::UNIX_EPOCH).ok()?.as_micros();
            se_types::format_timestamp(i64::try_from(micros).ok()?).ok()
        });
        let activity = if let Some(failure) = observed.failure.as_ref() {
            crate::harness::failure_class::classify_error_body(failure).activity_label()
        } else if observed.cancelling {
            "cancelling"
        } else if observed.active_input.is_some() {
            "working"
        } else {
            "idle"
        };
        let active = observed.active_input.is_some() && observed.failure.is_none();
        let silent_seconds = active
            .then(|| match (observed.phase_started, observed.last_event_at) {
                (Some(phase), Some(event)) => Some(phase.max(event).elapsed().as_secs()),
                (Some(phase), None) => Some(phase.elapsed().as_secs()),
                (None, Some(event)) => Some(event.elapsed().as_secs()),
                (None, None) => None,
            })
            .flatten();
        let stderr_warning = active
            .then_some(observed.live_stderr_issue)
            .flatten()
            .map(|cat| se_core::ops::AcpStderrWarning {
                category: cat.activity_label().into(),
                summary: format!("{} — {}", cat.summary(), cat.next_step("ACP")),
            });
        Ok(se_core::ops::AcpRuntimeView {
            activity: activity.into(),
            phase_started_at,
            phase_seconds: observed.phase_started.map(|at| at.elapsed().as_secs()),
            silent_seconds,
            stderr_warning,
            mode: observed.current_mode,
            last_permission_refusal: observed.permission_refusal.map(|v| v.reason),
            provisional_reply: observed
                .provisional_text
                .map(|v| se_core::ops::AcpReplyPreview {
                    text: v.text,
                    total_bytes: v.total_bytes,
                    omitted_bytes: v.omitted_bytes,
                }),
            failure: observed.failure,
        })
    }
}
impl Binding {
    /// The context usage the protocol agent last reported for this session.
    pub fn context(
        &self,
        configured: Option<u64>,
    ) -> Result<se_types::Read<se_core::ops::ContextWindowView>> {
        let usage = self.session.context()?;
        Ok(super::context_usage::view(
            usage,
            configured,
            "The protocol agent",
        ))
    }
}
fn error(reason: impl std::fmt::Display) -> SeError {
    se_core::scope::unreadable("ACP binding", &reason.to_string())
}

fn forwarded_env_value(
    settings: &se_config::config_policy::harness::InvocationSettings,
    key: &str,
) -> Option<std::ffi::OsString> {
    if let Some((_, value)) = settings
        .values
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(key))
    {
        return Some(std::ffi::OsString::from(value));
    }
    let configured = settings
        .environment
        .iter()
        .find(|name| name.eq_ignore_ascii_case(key))?;
    std::env::var_os(configured)
}

fn env_non_empty(
    settings: &se_config::config_policy::harness::InvocationSettings,
    key: &str,
) -> bool {
    forwarded_env_value(settings, key).is_some_and(|value| !value.is_empty())
}

fn env_truthy(settings: &se_config::config_policy::harness::InvocationSettings, key: &str) -> bool {
    forwarded_env_value(settings, key)
        .and_then(|value| value.into_string().ok())
        .is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
}

/// Choose a non-interactive ACP `authenticate` method backed by the harness's
/// explicitly forwarded environment. Explicit `AGY_ADC_AUTH=true` takes priority
/// over `GEMINI_API_KEY`; ambient `GOOGLE_CLOUD_*` variables alone never trigger
/// ADC authentication. For Grok Build, `XAI_API_KEY` selects `"xai.api_key"`
/// when the agent advertises `"xai.api_key"` or `"grok.com"` (Grok omits
/// `"xai.api_key"` unless an API base URL override is passed). Never triggers
/// interactive browser or terminal login flows.
fn select_env_auth_method(
    advertised: &[String],
    settings: &se_config::config_policy::harness::InvocationSettings,
) -> crate::acp::OpenAuth<'static> {
    if advertised.iter().any(|id| id == "agent-platform") && env_truthy(settings, "AGY_ADC_AUTH") {
        return crate::acp::OpenAuth::Advertised("agent-platform");
    }
    if advertised.iter().any(|id| id == "gemini-api-key")
        && env_non_empty(settings, "GEMINI_API_KEY")
    {
        return crate::acp::OpenAuth::Advertised("gemini-api-key");
    }
    if env_non_empty(settings, "XAI_API_KEY") {
        if advertised.iter().any(|id| id == "xai.api_key") {
            return crate::acp::OpenAuth::Advertised("xai.api_key");
        }
        if advertised.iter().any(|id| id == "grok.com") {
            return crate::acp::OpenAuth::AllowUnadvertised("xai.api_key");
        }
    }
    crate::acp::OpenAuth::None
}

fn looks_like_antigravity(harness: Option<&str>, advertised_auth: &[String]) -> bool {
    harness == Some("antigravity")
        || (advertised_auth.iter().any(|id| id == "oauth-personal")
            && advertised_auth.iter().any(|id| id == "gemini-api-key")
            && advertised_auth.iter().any(|id| id == "agent-platform"))
}

fn looks_like_grok(harness: Option<&str>, advertised_auth: &[String]) -> bool {
    harness == Some("grok")
        || advertised_auth
            .iter()
            .any(|id| matches!(id.as_str(), "grok.com" | "xai.api_key"))
}

fn looks_like_hermes(harness: Option<&str>, advertised_auth: &[String]) -> bool {
    harness == Some("hermes") || advertised_auth.iter().any(|id| id == "hermes-setup")
}

fn open_auth_remedy(harness: Option<&str>, advertised_auth: &[String]) -> Option<&'static str> {
    if looks_like_antigravity(harness, advertised_auth) {
        Some(
            "Sign in to Antigravity with `agy login` (or `agy acp --login` over SSH) in your own terminal, or set GEMINI_API_KEY (or AGY_ADC_AUTH=true with GOOGLE_CLOUD_PROJECT and GOOGLE_CLOUD_LOCATION) and restart the host, then retry launch.",
        )
    } else if looks_like_grok(harness, advertised_auth) {
        Some(
            "Sign in to Grok with `grok login` in your own terminal, or set XAI_API_KEY and restart the host, then retry launch.",
        )
    } else if looks_like_hermes(harness, advertised_auth) {
        Some(
            "Configure a provider for Hermes with `hermes model` (or `hermes acp --setup`) in your own terminal, or set OPENROUTER_API_KEY, ANTHROPIC_API_KEY, or OPENAI_API_KEY and restart the host, then retry launch.",
        )
    } else {
        None
    }
}

fn is_open_auth_failure(err: &SeError) -> bool {
    let msg = err.body.message();
    msg.starts_with("Cannot read ACP authentication:")
        || (msg.starts_with("Cannot read ACP operation:")
            && crate::acp::is_auth_required_error(err))
}
impl AcpHarness {
    pub fn new(
        io: Arc<dyn ProviderIoPlatform>,
        configuration: ConfigFile,
        se_executable: std::path::PathBuf,
        home: std::path::PathBuf,
        mcp_port: u16,
    ) -> Self {
        Self {
            io,
            configuration: RwLock::new(configuration),
            se_executable,
            home,
            mcp_port,
        }
    }
    pub fn update_configuration(&self, configuration: ConfigFile) -> Result<()> {
        configuration.validate()?;
        *self
            .configuration
            .write()
            .map_err(|_| error("ACP configuration lock is poisoned"))? = configuration;
        Ok(())
    }
    fn snapshot_configuration(&self) -> Result<ConfigFile> {
        Ok(self
            .configuration
            .read()
            .map_err(|_| error("ACP configuration lock is poisoned"))?
            .clone())
    }
    fn resolved(&self, request: &HarnessRequest) -> Result<ResolvedProfile> {
        let configuration = self.snapshot_configuration()?;
        Self::validate_launch(
            &configuration,
            &request.profile.named_profile,
            request.profile.model.as_deref(),
            request.profile.harness.as_deref(),
        )
    }
    pub fn validate_launch(
        configuration: &ConfigFile,
        named_profile: &str,
        model: Option<&str>,
        harness: Option<&str>,
    ) -> Result<ResolvedProfile> {
        let profile = configuration.resolve_profile(named_profile, Provider::Acp, true)?;
        let settings = configuration.acp_settings(harness, named_profile)?;
        let argument_model = settings.arguments.iter().any(|v| v.contains("{model}"));
        if argument_model && model.is_none() {
            return Err(error(
                "The selected harness's model binding requires a saved model. Select a model for this agent, or remove that binding to use the native harness default.",
            ));
        }
        Ok(profile)
    }
    fn attach_servers(
        &self,
        request: &HarnessRequest,
        http_mcp: bool,
    ) -> Result<Vec<serde_json::Value>> {
        if http_mcp && self.mcp_port != 0 {
            let bearer = std::str::from_utf8(request.mcp_bearer.expose())
                .map_err(|_| error("MCP bearer is not UTF-8"))?;
            let proof = std::str::from_utf8(request.launch_credential.expose())
                .map_err(|_| error("session proof is not UTF-8"))?;
            return Ok(vec![json!({
                "type": "http",
                "name": "stateengine",
                "url": format!("http://127.0.0.1:{}/mcp", self.mcp_port),
                "headers": [
                    {"name": "Authorization", "value": format!("Bearer {bearer}")},
                    {"name": "X-StateEngine-Session-Proof", "value": proof}
                ]
            })]);
        }
        let command = self
            .se_executable
            .to_str()
            .ok_or_else(|| error("the StateEngine executable path is not valid UTF-8"))?;
        let home = self
            .home
            .to_str()
            .ok_or_else(|| error("the state home path is not valid UTF-8"))?;
        Ok(vec![json!({
            "name": "stateengine",
            "command": command,
            "args": ["mcp", "--stdio"],
            "env": [
                {"name": "SE_SESSION", "value": request.identity.session.as_str()},
                {"name": "SE_HOME", "value": home}
            ]
        })])
    }
    async fn open_conversation(
        &self,
        session: &Session,
        request: &HarnessRequest,
        settings: &se_config::config_policy::harness::InvocationSettings,
        remaining: &impl Fn() -> CallContext,
    ) -> Result<String> {
        let http_mcp = session.supports_http_mcp(settings.unadvertised_http_mcp)?;
        let servers = self.attach_servers(request, http_mcp)?;
        let replay = attach_replay(request)?;
        let cwd = request.cwd.to_local()?;
        let cwd = cwd
            .to_str()
            .ok_or_else(|| error("protocol cwd is not UTF-8"))?;
        let auth_methods = session.auth_methods()?;
        let auth_method = select_env_auth_method(&auth_methods, settings);
        let conversation = match session
            .open_with_request(
                crate::acp::OpenRequest {
                    cwd,
                    mcp_servers: servers,
                    previous: replay,
                    required_mode: &settings.mode,
                    unadvertised_http_mcp: settings.unadvertised_http_mcp,
                    auth_method,
                },
                remaining(),
            )
            .await
        {
            Ok(conversation) => conversation,
            Err(mut err) => {
                if is_open_auth_failure(&err)
                    && let Some(text) =
                        open_auth_remedy(request.profile.harness.as_deref(), &auth_methods)
                {
                    err.body = err.body.with_remedy(se_types::Remedy {
                        text: text.into(),
                        command: Some(se_types::Cmd::Manual),
                    });
                }
                return Err(err);
            }
        };
        let cli_or_env_model = settings.arguments.iter().any(|v| v.contains("{model}"))
            || settings
                .model_arguments
                .iter()
                .any(|v| v.contains("{model}"))
            || settings.model_environment.is_some();
        if let Some(model) = request.profile.model.as_deref()
            && !cli_or_env_model
        {
            session.set_model(model, remaining()).await?;
        }
        if let Some(effort) = request
            .profile
            .provider_settings
            .reasoning_effort
            .as_deref()
            .or(request.profile.effort.as_deref())
        {
            session.set_reasoning_effort(effort, remaining()).await?;
        }
        Ok(conversation)
    }
}
pub fn bound(binding: &HarnessBinding) -> Result<&Arc<Binding>> {
    binding
        .get::<crate::harness::acp::Binding>()
        .ok_or_else(|| error("the original protocol binding is absent"))
}
impl Harness for AcpHarness {
    fn canonical_resume(&self) -> bool {
        true
    }
    fn transcript_path(&self, _binding: &HarnessBinding) -> Result<Option<std::path::PathBuf>> {
        Ok(None)
    }
    fn kind(&self) -> HarnessKind {
        HarnessKind::Acp
    }
    fn probe<'a>(
        &'a self,
        request: ProbeRequest,
        _cx: CallContext,
    ) -> HostFuture<'a, ProviderVersion> {
        Box::pin(async move {
            if request.kind != HarnessKind::Acp || !request.command.is_absolute() {
                return Err(error("the configured absolute executable is required"));
            }
            // The actual in-custody initialize exchange qualifies the protocol before input.
            Ok(ProviderVersion {
                kind: HarnessKind::Acp,
                executable: NativePath::from_local(request.command)?,
                version: "executable version not queried".into(),
                protocol: "ACP v1 required".into(),
            })
        })
    }
    fn configuration<'a>(
        &'a self,
        request: &'a HarnessRequest,
        _cx: CallContext,
    ) -> HostFuture<'a, ConfigPlan> {
        Box::pin(async move {
            self.resolved(request)?;
            Ok(ConfigPlan {
                edits: Vec::new(),
                ephemeral_files: Vec::new(),
            })
        })
    }
    fn invocation<'a>(
        &'a self,
        request: &'a HarnessRequest,
        _cx: CallContext,
    ) -> HostFuture<'a, ProviderInvocation> {
        Box::pin(async move {
            let configuration = self.snapshot_configuration()?;
            Self::validate_launch(
                &configuration,
                &request.profile.named_profile,
                request.profile.model.as_deref(),
                request.profile.harness.as_deref(),
            )?;
            let settings = configuration.acp_settings(
                request.profile.harness.as_deref(),
                &request.profile.named_profile,
            )?;
            let model = request.profile.model.as_deref();
            let mut arguments = settings.arguments;
            if model.is_some() {
                arguments.extend(settings.model_arguments);
            }
            let arguments = arguments
                .iter()
                .map(|v| v.replace("{model}", model.unwrap_or_default()).into())
                .collect();
            let mut environment = environment::inherited();
            // Provider-specific account/configuration stays with the provider. Forward only
            // the additional names explicitly selected by the human configuration.
            for key in &settings.environment {
                if let Some(value) = std::env::var_os(key) {
                    environment
                        .retain(|(name, _)| !name.to_string_lossy().eq_ignore_ascii_case(key));
                    environment.push((key.into(), value));
                }
            }
            for (key, value) in &settings.values {
                environment.retain(|(name, _)| !name.to_string_lossy().eq_ignore_ascii_case(key));
                environment.push((key.into(), value.into()));
            }
            if let (Some(key), Some(model)) = (&settings.model_environment, model) {
                environment.retain(|(name, _)| !name.to_string_lossy().eq_ignore_ascii_case(key));
                environment.push((key.into(), model.into()));
            }
            environment
                .retain(|(name, _)| !name.to_string_lossy().eq_ignore_ascii_case("SE_SESSION"));
            // The ACP child and its subprocesses see only the public handle;
            // se resolves the secret from the owner-only launch pin.
            environment.push((
                "SE_SESSION".into(),
                request.identity.session.as_str().into(),
            ));
            environment.retain(|(name, _)| !name.to_string_lossy().eq_ignore_ascii_case("SE_HOME"));
            environment.push(("SE_HOME".into(), self.home.as_os_str().to_owned()));
            Ok(ProviderInvocation {
                executable: request.executable.clone(),
                arguments,
                environment: se_proc::Environment {
                    entries: environment,
                },
            })
        })
    }
    fn attach<'a>(
        &'a self,
        attach: HarnessAttach,
        retained: &'a mut Option<HarnessBinding>,
        cx: CallContext,
    ) -> HostFuture<'a, LaunchOutcome> {
        Box::pin(async move {
            let request = attach.request;
            let configuration = self.snapshot_configuration()?;
            let resolved = Self::validate_launch(
                &configuration,
                &request.profile.named_profile,
                request.profile.model.as_deref(),
                request.profile.harness.as_deref(),
            )?;
            let (connection, incoming) =
                Connection::open(self.io.clone(), attach.transport, cx.generation).await;
            let policy = PermissionPolicy::from_saved(&resolved, request.permissions);
            let allow_terminal = matches!(
                (resolved.sandbox, policy),
                (
                    se_config::config_policy::EffectiveSandbox::Bypass,
                    PermissionPolicy::NeverAsk
                )
            );
            let session = Session::retain_with_capabilities(
                connection,
                incoming,
                policy,
                WorkspaceAccess::from_saved_sandbox(resolved.sandbox),
                allow_terminal,
                attach.provider_exit,
            )
            .await;
            let binding = Arc::new(Binding {
                session,
                identity: request.identity.clone(),
                initial: Mutex::new(Some((
                    request.key.as_str().into(),
                    crate::harness::with_seat_prompt(
                        configuration.atlas.enabled,
                        request.project_instructions.as_deref(),
                        request.initial_input.as_str(),
                    ),
                ))),
                incarnation: Mutex::new(None),
                capture_offset: AtomicU64::new(0),
                flushed_active: Mutex::new(None),
                failure_reported: AtomicBool::new(false),
                interrupted_captured: AtomicBool::new(false),
                interrupted_prefix: Mutex::new(None),
                cwd: request
                    .cwd
                    .to_local()?
                    .to_str()
                    .ok_or_else(|| error("protocol cwd is not UTF-8"))?
                    .into(),
            });
            let wrap = || HarnessBinding::new(binding.clone());
            *retained = Some(wrap());
            let until = crate::acp::until(&cx)?;
            let remaining = || CallContext {
                generation: cx.generation,
                timeout: until.saturating_duration_since(tokio::time::Instant::now()),
                cancellation: cx.cancellation.clone(),
            };
            binding.session.initialize(remaining()).await?;
            let settings = configuration.acp_settings(
                request.profile.harness.as_deref(),
                &request.profile.named_profile,
            )?;
            let conversation = self
                .open_conversation(&binding.session, &request, &settings, &remaining)
                .await?;
            let conversation = ProviderSessionId::new(conversation)?;
            let incarnation = serde_json::to_vec(&json!({
                "schema": "se.acp-completed-source/v1",
                "project": request.identity.project,
                "agent": request.identity.agent,
                "session": request.identity.session,
                "conversation": conversation,
                "lifecycle": attach.record.lifecycle,
                "root": attach.record.root,
                "owner": attach.record.owner
            }))
            .map_err(error)?;
            *binding
                .incarnation
                .lock()
                .map_err(|_| error("source state poisoned"))? = Some(incarnation);
            Ok(LaunchOutcome {
                witness: BindingWitness {
                    identity: request.identity,
                    conversation,
                    forked_from: None,
                    lifecycle: attach.record.lifecycle.clone(),
                    provider: ProviderVersion {
                        kind: HarnessKind::Acp,
                        executable: request.executable,
                        version: "agent version not queried".into(),
                        protocol: "ACP v1 (initialize witnessed)".into(),
                    },
                },
                binding: wrap(),
            })
        })
    }
    fn graceful_stop<'a>(
        &'a self,
        binding: &'a HarnessBinding,
        cx: CallContext,
    ) -> HostFuture<'a, ProviderInterrupt> {
        Box::pin(async move {
            let session = &bound(binding)?.session;
            let observation = session.observe()?;
            let conversation = ProviderSessionId::new(
                observation
                    .conversation
                    .ok_or_else(|| error("conversation identity is unavailable"))?,
            )?;
            let until = crate::acp::until(&cx)?;
            session.cancel(cx.clone()).await?;
            session
                .finish_input(CallContext {
                    timeout: until.saturating_duration_since(tokio::time::Instant::now()),
                    ..cx
                })
                .await?;
            Ok(ProviderInterrupt {
                unconfirmed_cleanup: None,
                conversation,
                requested: true,
                vendor_event: Read::Absent {
                    checked: "native exit is witnessed separately from protocol cancellation"
                        .into(),
                },
            })
        })
    }
    fn close_binding<'a>(
        &'a self,
        binding: &'a HarnessBinding,
        cx: CallContext,
    ) -> HostFuture<'a, ()> {
        Box::pin(async move {
            let session = &bound(binding)?.session;
            let until = crate::acp::until(&cx)?;
            // A stream that never ends may use at most half the bound, so the
            // close (and its child teardown) always keeps the other half.
            let drained = session
                .drain_stream(&CallContext {
                    generation: cx.generation,
                    timeout: cx.timeout / 2,
                    cancellation: cx.cancellation.clone(),
                })
                .await;
            let closed = session
                .close(CallContext {
                    timeout: until.saturating_duration_since(tokio::time::Instant::now()),
                    ..cx
                })
                .await;
            // Capture has already settled or recorded what it could not read,
            // so an undrained stream matters only when the close failed too.
            match (closed, drained) {
                (Err(error), Err(undrained)) => Err(error.with_cause(undrained)),
                (closed, _) => closed,
            }
        })
    }
}

impl AdapterBinding for Arc<Binding> {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn provider(&self) -> se_types::Provider {
        se_types::Provider::Acp
    }
    fn arm(&self, wake: &Arc<tokio::sync::Notify>) -> Result<()> {
        self.session.arm(wake)
    }
    fn observe(&self, capture: bool) -> Observation {
        let observed = match self.session.observe() {
            Ok(observed) => observed,
            Err(error) => {
                return Observation {
                    failure: Some(error.body),
                    ..Default::default()
                };
            }
        };
        let completed = !observed.completed.is_empty();
        let active_pending = capture && self.has_unflushed_active(&observed);
        let failure_pending =
            capture && observed.failure.is_some() && !self.failure_reported.load(Ordering::Acquire);
        let mut result = Observation {
            idle: Some(
                observed.active_input.is_none()
                    && !observed.cancelling
                    && observed.failure.is_none()
                    && observed.permissions.is_empty(),
            ),
            mail_pending: completed,
            capture_pending: (completed && capture) || active_pending || failure_pending,
            ..Default::default()
        };
        if !capture {
            for request in &observed.completed {
                if let Err(error) = self.session.discard_after_capture_opt_out(*request) {
                    result.failure = Some(error.body);
                    break;
                }
            }
        }
        if let Some(failure) = observed.failure {
            result.failure = Some(failure);
        }
        result
    }
    fn stop_policy(&self) -> StopPolicy {
        StopPolicy::default()
    }
    fn start_initial(&self, cx: CallContext) -> HostFuture<'_, ()> {
        Box::pin(async move {
            let initial = self
                .initial
                .lock()
                .map_err(|_| error("input state poisoned"))?
                .take();
            if let Some((key, text)) = initial {
                // Taking the original key precedes I/O; uncertain offers are never repeated.
                self.session.prompt(key, text, cx).await?;
            }
            Ok(())
        })
    }
    fn policy_notice(&self) -> Result<Option<String>> {
        Ok(Some(self.session.observe()?.policy_notice.into()))
    }
    fn pending_approvals(&self) -> Result<Vec<crate::harness::binding::PendingApproval>> {
        self.session.pending_approvals()
    }
    fn resolve_approval<'a>(
        &'a self,
        harness_request_id: &'a str,
        decision: crate::harness::binding::ApprovalDecision,
        reason: Option<&'a str>,
        cx: CallContext,
    ) -> HostFuture<'a, ()> {
        Box::pin(async move {
            self.session
                .resolve_approval(harness_request_id, decision, reason, cx)
                .await
        })
    }
}

fn attach_replay(request: &HarnessRequest) -> Result<Option<(&str, Vec<CapturedMessage>)>> {
    let replay: Option<(&str, Vec<CapturedMessage>)> = match &request.resume {
        Read::Present { value } => Some((
            value.as_str(),
            request
                .replay
                .clone()
                .ok_or_else(|| error("complete committed replay is required before resuming"))?,
        )),
        Read::Absent { .. } => None,
        Read::Unreadable { reason, .. } => return Err(error(reason)),
        Read::Unknown { what } => return Err(error(what)),
    };
    Ok(replay)
}

#[cfg(test)]
mod auth_selection_tests {
    use super::*;
    use std::collections::BTreeMap;

    fn settings_with_xai_key() -> se_config::config_policy::harness::InvocationSettings {
        let mut values = BTreeMap::new();
        values.insert("XAI_API_KEY".into(), "xai-test".into());
        se_config::config_policy::harness::InvocationSettings {
            arguments: Vec::new(),
            model_arguments: Vec::new(),
            environment: vec!["XAI_API_KEY".into()],
            values,
            model_environment: None,
            unadvertised_http_mcp: false,
            mode: String::new(),
        }
    }

    #[test]
    fn non_grok_harnesses_with_xai_key_never_select_grok_auth() {
        let settings = settings_with_xai_key();
        let unrelated = vec!["oauth-personal".into(), "openai-api-key".into()];
        assert_eq!(
            select_env_auth_method(&unrelated, &settings),
            crate::acp::OpenAuth::None
        );
        assert_eq!(
            select_env_auth_method(&[], &settings),
            crate::acp::OpenAuth::None
        );
    }

    #[test]
    fn grok_advertised_methods_select_advertised_or_unadvertised_xai_key() {
        let settings = settings_with_xai_key();
        assert_eq!(
            select_env_auth_method(&["grok.com".into()], &settings),
            crate::acp::OpenAuth::AllowUnadvertised("xai.api_key")
        );
        assert_eq!(
            select_env_auth_method(&["xai.api_key".into(), "grok.com".into()], &settings),
            crate::acp::OpenAuth::Advertised("xai.api_key")
        );
    }
}
