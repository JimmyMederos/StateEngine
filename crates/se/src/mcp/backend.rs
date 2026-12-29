//! Session-only native forwarding for the shared MCP consumer. No store is
//! opened directly and no machine credential or owner fallback exists here.
use se_config::config_policy::ConfigFile;
use se_core::{
    ops::{AnyOp, IdentityWhoami, ProjectStatus},
    scope,
    store_error::store_error,
};
use se_host::{
    client::{ClientOptions, lease::Deadline},
    mcp::McpPrincipal,
};
use se_types::{AgentId, ProjectId, Result, Secret};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, path::PathBuf, sync::Arc, time::Instant};

pub struct Backend {
    home: Option<PathBuf>,
    client: Option<crate::ipc::session::SessionForwarder>,
    warmed: bool,
    guest_started_host: bool,
    managed_hash: Option<[u8; 32]>,
    /// Bound principal per capability digest. The credential's project and
    /// agent binding is fixed for the credential's life, so one authenticated
    /// identity read serves every later caller-assertion check on the same
    /// capability; a stopped, revoked or restarted session is refused by the
    /// host admission of the real operation that follows.
    principals: HashMap<[u8; 32], McpPrincipal>,
}
impl Backend {
    pub fn new(home: Option<PathBuf>) -> Self {
        Self {
            home,
            client: None,
            warmed: false,
            guest_started_host: false,
            managed_hash: None,
            principals: HashMap::new(),
        }
    }

    pub fn capability(
        &mut self,
        metadata: Option<&serde_json::Value>,
        supplied: Option<Arc<Secret>>,
    ) -> Result<Option<Arc<Secret>>> {
        self.guest_started_host = false;
        if let Some(metadata) = metadata {
            let object = metadata
                .as_object()
                .ok_or_else(|| invalid_capability("MCP _meta must be an object"))?;
            if let Some(value) = object.get("stateengine.session-capability-v1") {
                let text = value
                    .as_str()
                    .filter(|text| !text.is_empty() && text.len() <= 1024)
                    .ok_or_else(|| {
                        invalid_capability(
                            "explicit session metadata must contain a bounded capability string",
                        )
                    })?;
                let secret = metadata_secret(text)?;
                self.drop_leased();
                return Ok(Some(Arc::new(secret)));
            }
        }
        if supplied.is_some() {
            self.drop_leased();
            return Ok(supplied);
        }
        if std::env::var_os("SE_SESSION").is_none() {
            let started_host = self.ensure_guest(Instant::now())?;
            self.guest_started_host |= started_host;
            let policy = crate::ipc::PreReplyPolicy::from_autostart(self.guest_started_host);
            return self
                .client
                .as_ref()
                .and_then(crate::ipc::session::SessionForwarder::guest_ticket)
                .map(|ticket| Some(Arc::clone(&ticket.secret)))
                .ok_or_else(|| {
                    policy.map_pre_reply(invalid_capability("host did not issue a guest ticket"))
                });
        }
        let home = crate::bootstrap::state_home(self.home.clone())?;
        let secret = crate::bootstrap::session_input(&home)?
            .ok_or_else(|| invalid_capability("the launched session handle disappeared"))?;
        let hash: [u8; 32] = Sha256::digest(secret.expose()).into();
        if self.managed_hash.is_some_and(|previous| previous != hash) {
            self.client = None;
            self.principals.clear();
        }
        self.managed_hash = Some(hash);
        Ok(Some(Arc::new(secret)))
    }
    fn drop_leased(&mut self) {
        if self.client.take_if(|client| client.is_leased()).is_some() {
            self.guest_started_host = false;
        }
    }
    /// A fresh authenticated read on every call: the contract is liveness, so
    /// this deliberately does not read the principal memo. During launch, a
    /// verified `Prepared` pin returns `SessionNotActive` (never for revoked,
    /// expired, fenced or wrong-purpose pins), allowing discovery before C3 commits.
    pub fn check_session(&mut self, secret: &Secret) -> Result<()> {
        let mut started_host = std::mem::take(&mut self.guest_started_host);
        match self.call_once(
            secret,
            AnyOp::ProjectStatus(ProjectStatus::default()),
            &mut started_host,
        ) {
            Ok(_) => Ok(()),
            Err(error) if is_session_not_active(&error) => Ok(()),
            Err(error) => Err(error),
        }
    }
    /// The capability's bound project and agent, memoized per capability.
    /// Identity is the cheapest operation that authenticates the session and
    /// returns the binding: `project.status` carries both ids too, but it
    /// walks every agent and the runtime for data an assertion check never
    /// reads. The memo is sound because the binding is a property of the
    /// credential; the host rechecks the credential on every real exchange.
    fn principal(&mut self, secret: &Secret) -> Result<McpPrincipal> {
        if let Some(ticket) = self
            .client
            .as_ref()
            .and_then(crate::ipc::session::SessionForwarder::guest_ticket)
            && ticket.secret.expose() == secret.expose()
        {
            return Ok(McpPrincipal {
                project: ticket.project.clone(),
                agent: None,
            });
        }
        let key: [u8; 32] = Sha256::digest(secret.expose()).into();
        if let Some(principal) = self.principals.get(&key) {
            return Ok(principal.clone());
        }
        // A door serves its launch pin plus at most a few explicit metadata
        // capabilities; bounding keeps this a memo, not a second identity store.
        if self.principals.len() >= 4 {
            self.principals.clear();
        }
        let identity = self.call(secret, AnyOp::IdentityWhoami(IdentityWhoami))?;
        let id = |path: &str| {
            identity
                .pointer(path)
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    scope::unreadable(
                        "MCP bound principal",
                        "authenticated identity did not supply an exact project and agent",
                    )
                })
        };
        let principal = McpPrincipal {
            project: id("/project/id")?.parse::<ProjectId>()?,
            agent: Some(id("/agent/id")?.parse::<AgentId>()?),
        };
        self.principals.insert(key, principal.clone());
        Ok(principal)
    }
    fn ensure_client(
        &mut self,
        secret: &Secret,
        operation: &AnyOp,
        started: Instant,
    ) -> Result<bool> {
        // An incomplete exchange consumed the retained channel; rediscover.
        self.client.take_if(|client| client.is_consumed());
        if self.client.is_some() {
            return Ok(false);
        }
        let cold = !self.warmed;
        let mut started_host = false;
        let connected = super::connect::session(|limit| {
            let autostart = std::env::var_os("SE_SESSION").is_some();
            let discovered = discover_endpoint(
                self.home.clone(),
                autostart.then_some(operation),
                started,
                limit,
            )?;
            started_host |= discovered.started_host;
            let mut options = discovered.options;
            let endpoint = discovered.endpoint;
            let attempt = if cold {
                crate::ipc::session::SessionForwarder::connect_cold(&endpoint, secret, &options)
            } else {
                crate::ipc::session::SessionForwarder::connect(&endpoint, secret, &options)
            };
            match attempt {
                Err(error) if expired_session(&error) && autostart => {
                    options.timeout = crate::route::execute::options().timeout;
                    charge_elapsed(&mut options, started)?;
                    if let Some(limit) = limit {
                        options.timeout = options.timeout.min(limit.remaining()?);
                    }
                    crate::ipc::session::SessionForwarder::connect_renewed(
                        &endpoint, secret, &options, cold,
                    )
                }
                other => other,
            }
        })
        .map_err(|e| crate::ipc::PreReplyPolicy::from_autostart(started_host).map_pre_reply(e))?;
        self.client = Some(connected);
        self.warmed = true;
        Ok(started_host)
    }

    pub fn call(&mut self, secret: &Secret, operation: AnyOp) -> Result<serde_json::Value> {
        let started = Instant::now();
        let launched = self.managed_hash == Some(Sha256::digest(secret.expose()).into());
        let mut started_host = std::mem::take(&mut self.guest_started_host);
        loop {
            match self.call_once(secret, operation.clone(), &mut started_host) {
                Err(error) if is_session_not_active(&error) && launched => {
                    let mut options = crate::route::execute::options();
                    charge_elapsed(&mut options, started).map_err(|e| {
                        crate::ipc::PreReplyPolicy::from_autostart(started_host).map_pre_reply(e)
                    })?;
                    std::thread::sleep(options.timeout.min(std::time::Duration::from_millis(25)));
                }
                other => return other,
            }
        }
    }

    fn call_once(
        &mut self,
        secret: &Secret,
        operation: AnyOp,
        started_host: &mut bool,
    ) -> Result<serde_json::Value> {
        let mut options = crate::route::execute::options();
        let started = Instant::now();
        *started_host |= self.ensure_client(secret, &operation, started)?;
        let policy = crate::ipc::PreReplyPolicy::from_autostart(*started_host);
        // Discovery/authentication consume this call's original budget too.
        options.timeout = crate::ipc::mcp_timeout(&operation);
        charge_elapsed(&mut options, started).map_err(|e| policy.map_pre_reply(e))?;
        let guest_project = self.client.as_ref().and_then(|client| {
            client.guest_ticket().and_then(|ticket| {
                (ticket.secret.expose() == secret.expose()).then(|| ticket.project.clone())
            })
        });
        let first = self
            .client
            .as_mut()
            .ok_or_else(|| {
                policy.map_pre_reply(se_types::SeError::invalid(
                    "MCP IPC",
                    "the retained session channel",
                ))
            })?
            .forward(secret, operation.clone(), &options, policy);
        let output = match first {
            Err(error)
                if guest_project.is_some()
                    && operation.meta().effect == se_core::registry::Effect::Read
                    && error.code() == se_types::Code::IpcUnavailable =>
            {
                self.reconnect_guest(guest_project.as_ref(), operation, started, *started_host)?
            }
            Err(error) if expired_session(&error) && std::env::var_os("SE_SESSION").is_some() => {
                self.client = None;
                let DiscoveredEndpoint {
                    endpoint,
                    mut options,
                    ..
                } = discover_endpoint(self.home.clone(), None, started, None)
                    .map_err(|e| policy.map_pre_reply(e))?;
                let mut client = crate::ipc::session::SessionForwarder::connect_renewed(
                    &endpoint, secret, &options, false,
                )
                .map_err(|e| policy.map_pre_reply(e))?;
                options.timeout = crate::ipc::mcp_timeout(&operation);
                charge_elapsed(&mut options, started).map_err(|e| policy.map_pre_reply(e))?;
                let output = client.forward(secret, operation, &options, policy)?;
                self.client = Some(client);
                output
            }
            other => other?,
        };
        // A confirmed write is retained if final formatting later fails; this
        // conversion is infallible for the closed core families in normal use.
        serde_json::to_value(output).map_err(|_| {
            se_types::SeError::invalid("MCP result", "the complete registered core output family")
        })
    }

    fn reconnect_guest(
        &mut self,
        project: Option<&ProjectId>,
        operation: AnyOp,
        started: Instant,
        prior_started: bool,
    ) -> Result<se_core::ops::AnyOutput> {
        self.client = None;
        self.guest_started_host = false;
        let started_host = prior_started
            | self.ensure_guest(started).map_err(|e| {
                crate::ipc::PreReplyPolicy::from_autostart(prior_started).map_pre_reply(e)
            })?;
        let policy = crate::ipc::PreReplyPolicy::from_autostart(started_host);
        let missing = || {
            policy.map_pre_reply(invalid_capability(
                "host did not issue a replacement guest ticket",
            ))
        };
        let client = self.client.as_mut().ok_or_else(missing)?;
        let ticket = client.guest_ticket().ok_or_else(missing)?;
        if Some(&ticket.project) != project {
            return Err(policy.map_pre_reply(invalid_capability(
                "the registered project changed during reconnect",
            )));
        }
        let replacement = Arc::clone(&ticket.secret);
        let mut options = crate::route::execute::options();
        charge_elapsed(&mut options, started).map_err(|e| policy.map_pre_reply(e))?;
        client.forward(&replacement, operation, &options, policy)
    }

    fn ensure_guest(&mut self, started: Instant) -> Result<bool> {
        self.client.take_if(|client| client.is_consumed());
        if self
            .client
            .as_ref()
            .and_then(crate::ipc::session::SessionForwarder::guest_ticket)
            .is_some()
        {
            return Ok(false);
        }
        let op = AnyOp::ProjectStatus(ProjectStatus::default());
        let mut started_host = false;
        self.client = Some(
            super::connect::session(|limit| {
                let discovered = discover_endpoint(self.home.clone(), Some(&op), started, limit)?;
                started_host |= discovered.started_host;
                let cwd = se_types::NativePath::from_local(
                    discovered
                        .cwd
                        .ok_or_else(|| invalid_capability("missing working directory"))?,
                )?;
                crate::ipc::session::SessionForwarder::connect_guest(
                    &discovered.endpoint,
                    cwd,
                    &discovered.options,
                    !self.warmed,
                )
            })
            .map_err(|e| {
                crate::ipc::PreReplyPolicy::from_autostart(started_host).map_pre_reply(e)
            })?,
        );
        self.warmed = true;
        Ok(started_host)
    }
}
struct DiscoveredEndpoint {
    endpoint: se_host::EndpointRecord,
    options: ClientOptions,
    cwd: Option<PathBuf>,
    started_host: bool,
}
fn discover_endpoint(
    home: Option<PathBuf>,
    autostart: Option<&AnyOp>,
    started: Instant,
    limit: Option<&Deadline>,
) -> Result<DiscoveredEndpoint> {
    let mut options = crate::route::execute::options();
    charge_elapsed(&mut options, started)?;
    if let Some(limit) = limit {
        options.timeout = options.timeout.min(limit.remaining()?);
    }
    let bound = Deadline::from_options(&options)?;
    let (home, endpoint, cwd, started_host) = if let Some(operation) = autostart {
        let cx = crate::bootstrap::Bootstrap::resolve(home, None, false, true, operation)?;
        let files =
            crate::route::files::Files::open(&cx.home).map_err(|error| store_error(&error))?;
        let host = crate::route::autostart::endpoint_status(&cx, &files, &bound, &mut |message| {
            use std::io::Write;
            writeln!(std::io::stderr().lock(), "{message}")
        })?;
        (cx.home, host.endpoint, Some(cx.cwd), host.started)
    } else {
        let home = crate::bootstrap::state_home(home)?;
        let files = crate::route::files::Files::open(&home).map_err(|error| store_error(&error))?;
        let endpoint = scope::require_present(
            crate::route::execute::endpoint(&files)?,
            "live runtime endpoint",
            "Launch this agent through StateEngine or run se up in this data home; MCP never writes directly or uses owner authority.",
        )?;
        (home, endpoint, None, false)
    };
    let policy = crate::ipc::PreReplyPolicy::from_autostart(started_host);
    crate::ipc::restore_host_image(&home, &endpoint, &bound).map_err(|error| {
        policy.map_pre_reply(scope::unreadable(
            "protected executable cache",
            &error.to_string(),
        ))
    })?;
    options.timeout = bound.remaining().map_err(|e| policy.map_pre_reply(e))?;
    options.expected_generation = Some(endpoint.generation);
    Ok(DiscoveredEndpoint {
        endpoint,
        options,
        cwd,
        started_host,
    })
}
fn expired_session(error: &se_types::SeError) -> bool {
    matches!(error.body.detail(), se_types::Detail::CapabilityInvalid(detail)
        if detail.subject == "presented" && detail.reason == "expired")
}
fn is_session_not_active(error: &se_types::SeError) -> bool {
    matches!(error.body.detail(), se_types::Detail::SessionNotActive(_))
}
fn charge_elapsed(options: &mut ClientOptions, started: Instant) -> Result<()> {
    options.timeout = options
        .timeout
        .checked_sub(started.elapsed())
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| {
            se_types::SeError::new(se_types::Detail::DeadlineExceeded(
                se_types::details::DeadlineExceeded {
                    op: "MCP call".into(),
                    deadline_ms: u64::try_from(options.timeout.as_millis()).unwrap_or(u64::MAX),
                },
            ))
        })?;
    Ok(())
}

fn metadata_secret(text: &str) -> Result<Secret> {
    let (session, encoded) = text
        .strip_prefix("sec1.")
        .and_then(|rest| rest.rsplit_once('.'))
        .ok_or_else(|| invalid_capability("expected a sec1 session capability"))?;
    let _: se_types::SessionId = session
        .parse()
        .map_err(|_| invalid_capability("capability must name a canonical session"))?;
    if encoded.len() != 43
        || !encoded
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(invalid_capability(
            "capability must contain the bounded base64url secret",
        ));
    }
    Secret::new(text.as_bytes().to_vec())
}

fn invalid_capability(reason: &str) -> se_types::SeError {
    se_types::SeError::new(se_types::Detail::CapabilityInvalid(se_types::details::CapabilityInvalid {
        subject: "MCP session identity".into(), reason: reason.into(),
        next_step: "Use the launched session's protected pin or valid per-call metadata; identity never falls back to the owner".into(),
    }))
}
impl se_host::McpBackend for Backend {
    fn allows_anonymous_guest(&self) -> bool {
        true
    }
    fn capability(
        &mut self,
        metadata: Option<&serde_json::Value>,
        supplied: Option<Arc<Secret>>,
    ) -> Result<Option<Arc<Secret>>> {
        Backend::capability(self, metadata, supplied)
    }
    fn configured_atlas(&mut self) -> Option<Result<bool>> {
        Some(configured_atlas(self.home.clone()))
    }
    fn local_initialization(&mut self) -> Option<se_mcp::Initialization> {
        std::env::var_os("SE_SESSION")?;
        let op = AnyOp::ProjectStatus(ProjectStatus::default());
        let cx = crate::bootstrap::Bootstrap::resolve(self.home.clone(), None, false, true, &op);
        // An unreadable configuration does not prevent loading a saved role.
        let session = || {
            let home = crate::bootstrap::state_home(self.home.clone())?;
            let secret = crate::bootstrap::session_input(&home)?;
            Ok((home, secret))
        };
        let (pin, config) = match cx {
            Ok(cx) => (Ok((cx.home, cx.session)), Ok(cx.config.value)),
            Err(error) => (session(), Err(error)),
        };
        let facts = pin.and_then(|(home, secret)| {
            let secret = secret
                .ok_or_else(|| invalid_capability("the launched session handle disappeared"))?;
            crate::route::setup::uncommitted(crate::route::admit::seat_initialization(
                &home,
                &secret,
                config.as_ref().ok(),
            ))
        });
        let mut init = facts.unwrap_or_else(|error| se_mcp::Initialization {
            atlas: false,
            role: Err(error.body.clone().into()),
            project: match &config {
                Ok(config) if config.projects.is_empty() => Ok(None),
                _ => Err(error),
            },
        });
        if let Err(error) = config {
            init.project = Err(error);
        }
        Some(init)
    }
    async fn check_session(&mut self, capability: Arc<Secret>) -> Result<()> {
        Backend::check_session(self, &capability)
    }
    async fn bound_principal(&mut self, capability: Arc<Secret>) -> Result<McpPrincipal> {
        Backend::principal(self, &capability)
    }
    fn request_started_host(&self) -> bool {
        self.guest_started_host
    }
    fn clear_request_started_host(&mut self) {
        self.guest_started_host = false;
    }
    async fn atlas_available(&mut self, capability: Arc<Secret>) -> Result<bool> {
        let mut started_host = std::mem::take(&mut self.guest_started_host);
        let status = self.call_once(
            &capability,
            AnyOp::ProjectStatus(ProjectStatus::default()),
            &mut started_host,
        );
        atlas_after_status(status, self.home.clone())
    }
    async fn call(
        &mut self,
        capability: Arc<Secret>,
        operation: AnyOp,
    ) -> Result<serde_json::Value> {
        Backend::call(self, &capability, operation)
    }
    fn response_limit(&self) -> usize {
        // The stdio frame keeps one byte for its terminating newline.
        se_host::client::wire::MAX_FRAME_BYTES - 1
    }
}

/// The selected configuration, read without a running host.
pub(super) fn configuration(home: Option<PathBuf>) -> Result<ConfigFile> {
    let op = AnyOp::ProjectStatus(ProjectStatus::default());
    crate::bootstrap::Bootstrap::resolve(home, None, false, true, &op).map(|cx| cx.config.value)
}

/// The configured Atlas setting, read without a running host, for discovery
/// before a session is authenticated.
pub(super) fn configured_atlas(home: Option<PathBuf>) -> Result<bool> {
    configuration(home).map(|configuration| configuration.atlas.enabled)
}

/// Whether authenticated status reports an Atlas controller tools can use. A
/// session that is no longer active falls back to the configured setting.
pub(super) fn atlas_after_status(
    status: Result<serde_json::Value>,
    home: Option<std::path::PathBuf>,
) -> Result<bool> {
    match status {
        Ok(status) => atlas_in_status(&status),
        Err(error) if is_session_not_active(&error) => configured_atlas(home),
        Err(error) => Err(error),
    }
}

/// The Atlas controller availability an authenticated status reports; the
/// coordination home's status reports it unavailable.
fn atlas_in_status(status: &serde_json::Value) -> Result<bool> {
    match status
        .pointer("/atlas/state")
        .and_then(serde_json::Value::as_str)
    {
        Some("unavailable" | "not-built" | "disabled") => Ok(false),
        Some(
            "unknown" | "preparing" | "unreadable" | "dormant" | "absent" | "updating" | "current"
            | "partial" | "suspended" | "draining" | "closed",
        ) => Ok(true),
        _ => Err(scope::unreadable(
            "MCP Atlas discovery",
            "authenticated status did not supply recognized controller availability; preserve the home and check se status",
        )),
    }
}
