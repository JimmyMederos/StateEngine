//! Native handshake and per-call routing around the sole core operation decoder.
//! The concrete executor consumes RoutedCall; no second dispatcher trait exists.
use super::timings::{self, Mode};
use super::{
    admission::{AdmissionContext, ConnectionGrant},
    *,
};
use crate::client::{
    endpoint::{RuntimeStopReply, RuntimeStopRequest},
    lease::Deadline,
};
use crate::{
    AuthorizedConnection, HandshakeInput, IpcConnection, IpcRequest, IpcResponse, IpcResult,
    OperationOutput, PendingIpcHandshake, PresentedAuthority,
};
use se_types::{ErrorEnvelope, RenderCx, Result, SeError};
use std::time::Instant;

mod greeting;

pub enum AcceptedPeer {
    Operation(Box<HostedConnection>),
    Stop(Box<AuthorizedStop>),
    Rebound,
}
pub struct HostedConnection {
    pub(super) connection: IpcConnection,
    pub(super) grant: ConnectionGrant,
}
pub struct AuthorizedStop {
    pending: PendingIpcHandshake,
}
impl AuthorizedStop {
    pub fn request(&self) -> Result<&RuntimeStopRequest> {
        match self.pending.input() {
            HandshakeInput::Stop(request) => Ok(request),
            HandshakeInput::Call(_) | HandshakeInput::Rebind(_) => Err(SeError::invalid(
                "runtime stop handshake",
                "an authenticated stop request",
            )),
        }
    }
    pub async fn reply(self, reply: &RuntimeStopReply, deadline: &Deadline) -> Result<()> {
        self.pending
            .finish_stop(AuthorizedConnection { _private: () }, reply, deadline)
            .await
    }
}
pub enum RoutedCall {
    Prepared(PreparedCall),
    Deferred {
        admitted: Box<HostedCall>,
        /// Untrusted signal only; source authority comes from the supervisor pin.
        hook: Option<Box<crate::ClaudeHookInput>>,
    },
}

pub struct AdmittedExchange {
    pub(super) connection: HostedConnection,
    pub(super) request_id: u64,
    call: Option<Result<RoutedCall>>,
    /// An owner terminal's launch sign-in, scoped around this call's execution.
    pub(super) sign_in: Option<crate::launch_sign_in::SignIn>,
    pub(super) adopted: Option<crate::adoption::NativeCall>,
    #[cfg(feature = "remote")]
    owner: Option<crate::remote::OwnerCall>,
    external: Option<super::admission::external::ExternalCall>,
    subscribe: Option<crate::events::AdmittedSubscribe>,
    admission: Option<se_core::ops::HostPhaseSpan>,
    admitted_at: Instant,
}
#[derive(Clone)]
pub struct HostedRouter {
    pub(crate) image_sha256: se_types::Sha256,
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    pub(super) memory_reclaim: Option<super::memory::MemoryReclaim>,
    pub(crate) execution: ExecutionContext,
    pub(crate) sources: TranscriptBindings,
    pub(crate) context: AdmissionContext,
    response_bytes: std::num::NonZeroU32,
    store_id: Option<String>,
    pub(crate) fenced: std::sync::Arc<std::sync::atomic::AtomicBool>,
    http_port: std::sync::Arc<std::sync::OnceLock<u16>>,
}
impl HostedRuntime {
    pub fn router(&self) -> Result<HostedRouter> {
        if self.phase != crate::HostPhase::Ready {
            return Err(SeError::invalid("host router", "a ready runtime"));
        }
        Ok(HostedRouter {
            image_sha256: self.image_sha256,
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            memory_reclaim: self.memory_reclaim.clone(),
            execution: self.execution.clone(),
            sources: self.sources.clone(),
            context: self.admission_context(),
            response_bytes: self.response_bytes,
            store_id: self.lease.store_id(),
            fenced: std::sync::Arc::clone(&self.fenced),
            http_port: std::sync::Arc::clone(&self.http_port),
        })
    }
}
impl HostedRouter {
    pub(crate) fn check_open(&self) -> Result<()> {
        if self.fenced.load(std::sync::atomic::Ordering::Acquire)
            || self
                .execution
                .ownership_fault
                .failed
                .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(SeError::invalid(
                "host admission",
                "a ready runtime before its drain fence",
            ));
        }
        Ok(())
    }
    /// Run once in each accepted connection task, independently of OS accept.
    pub async fn authenticate_stream(
        &self,
        stream: crate::AcceptedIpcStream,
        deadline: &Deadline,
    ) -> Result<AcceptedPeer> {
        self.check_open()?;
        self.authenticate(stream.handshake().await?, deadline).await
    }
    pub async fn authenticate(
        &self,
        pending: PendingIpcHandshake,
        deadline: &Deadline,
    ) -> Result<AcceptedPeer> {
        self.check_open()?;
        if matches!(pending.input(), HandshakeInput::Rebind(_)) {
            let context = self.context.clone();
            let bound = deadline.clone();
            let (pending, admitted) = self
                .execution
                .blocking
                .run_owned(deadline, move || {
                    let admitted = context.admit_rebind(&pending, &bound);
                    Ok((pending, admitted))
                })
                .await?;
            let result = async {
                admitted?;
                let custody = self.execution.custody.get().ok_or_else(|| {
                    SeError::invalid(
                        "rebind",
                        "an active coordinator with registered service custody",
                    )
                })?;
                let HandshakeInput::Rebind(request) = pending.input() else {
                    return Err(SeError::invalid("rebind", "a native restart request"));
                };
                custody
                    .rebind(
                        pending.peer(),
                        &request.project_id,
                        &request.agent_id,
                        &request.control_endpoint,
                        deadline,
                    )
                    .await
            }
            .await;
            match result {
                Ok(reply) => {
                    self.check_open()?;
                    let bound = deadline.clone();
                    let (pending, checked) = self
                        .execution
                        .blocking
                        .run_owned(deadline, move || {
                            let checked = pending.recheck_rebind_peer(&bound);
                            Ok((pending, checked))
                        })
                        .await?;
                    if let Err(error) = checked {
                        pending.refuse(envelope(&error)?).await?;
                        return Err(error);
                    }
                    pending.finish_rebind(&reply, deadline).await?;
                    if let Some(custody) = self.execution.custody.get() {
                        custody.rebind_replied(&reply, deadline).await?;
                    }
                    return Ok(AcceptedPeer::Rebound);
                }
                Err(error) => {
                    pending.refuse(envelope(&error)?).await?;
                    return Err(error);
                }
            }
        }
        let (pending, grant) = self.greet(pending, deadline).await?;
        let grant = match grant {
            Ok(grant) => grant,
            Err(error) => {
                pending.refuse(envelope(&error)?).await?;
                return Err(error);
            }
        };
        self.check_open()?;
        if matches!(pending.input(), HandshakeInput::Stop(_)) {
            return Ok(AcceptedPeer::Stop(Box::new(AuthorizedStop { pending })));
        }
        let connection = pending
            .finish_with_guest(
                AuthorizedConnection { _private: () },
                self.response_bytes,
                grant.connection_ticket(),
                self.store_id.as_deref(),
            )
            .await?;
        Ok(AcceptedPeer::Operation(Box::new(HostedConnection {
            connection,
            grant,
        })))
    }
    pub async fn read_call(
        &self,
        mut connection: HostedConnection,
        deadline: &Deadline,
    ) -> Result<Option<AdmittedExchange>> {
        self.check_open()?;
        let Some(wire) = connection
            .connection
            .read_request_or_closed(deadline)
            .await?
        else {
            return Ok(None);
        };
        self.admit_request(connection, wire, deadline).await
    }
    pub(crate) async fn read_call_idle(
        &self,
        mut connection: HostedConnection,
        idle: &Deadline,
    ) -> Result<Option<(AdmittedExchange, Deadline)>> {
        self.check_open()?;
        let Some((wire, deadline)) = connection.connection.read_after_idle(idle).await? else {
            return Ok(None);
        };
        let exchange = self.admit_request(connection, wire, &deadline).await?;
        Ok(exchange.map(|exchange| (exchange, deadline)))
    }
    async fn admit_request(
        &self,
        connection: HostedConnection,
        mut wire: crate::IpcEnvelope,
        deadline: &Deadline,
    ) -> Result<Option<AdmittedExchange>> {
        let admitted_at = Instant::now();
        let request_id = wire.request_id;
        let owner = connection.connection.connection_authority();
        let sign_in = crate::launch_sign_in::take(owner, &mut wire)?;
        self.check_open()?;
        let context = self.context.clone();
        let execution = self.execution.clone();
        let request_deadline = deadline.clone();
        let fenced = std::sync::Arc::clone(&self.fenced);
        let (mut exchange, span) =
            timings::blocking(&self.execution.blocking, Mode::Owned, deadline, move || {
                let call = if fenced.load(std::sync::atomic::Ordering::Acquire) {
                    Err(SeError::invalid(
                        "host admission",
                        "a call admitted before its drain fence",
                    ))
                } else {
                    route(
                        &context,
                        &connection,
                        wire,
                        &execution,
                        request_deadline,
                        admitted_at,
                    )
                };
                #[cfg(feature = "remote")]
                let mut owner = None;
                let mut adopted = None;
                let mut external = None;
                let mut subscribe = None;
                let call = match call {
                    Ok(RouteChoice::Adopt(call)) => {
                        adopted = Some(*call);
                        None
                    }
                    #[cfg(feature = "remote")]
                    Ok(RouteChoice::Owner(call)) => {
                        owner = Some(*call);
                        None
                    }
                    Ok(RouteChoice::External(call)) => {
                        external = Some(*call);
                        None
                    }
                    Ok(RouteChoice::Subscribe(call)) => {
                        subscribe = Some(*call);
                        None
                    }
                    Ok(RouteChoice::Core(call)) => Some(Ok(*call)),
                    Err(error) => Some(Err(error)),
                };
                Ok(Some(AdmittedExchange {
                    connection,
                    request_id,
                    call,
                    sign_in: None,
                    adopted,
                    #[cfg(feature = "remote")]
                    owner,
                    external,
                    subscribe,
                    admission: None,
                    admitted_at,
                }))
            })
            .await?;
        if let Some(exchange) = &mut exchange {
            exchange.admission = Some(span);
            exchange.sign_in = sign_in;
        }
        Ok(exchange)
    }
}
impl HostedConnection {
    pub(crate) async fn wait_for_peer_close(&self) -> Result<()> {
        self.connection.wait_for_peer_close().await
    }
}
impl AdmittedExchange {
    pub(crate) async fn wait_for_peer_close(&self) -> Result<()> {
        self.connection.connection.wait_for_peer_close().await
    }

    #[cfg(feature = "remote")]
    pub(crate) fn take_owner_call(&mut self) -> Option<crate::remote::OwnerCall> {
        self.owner.take()
    }
    #[cfg(feature = "remote")]
    pub(crate) async fn reply_owner(
        self,
        result: Result<crate::remote::OwnerOutput>,
        deadline: &Deadline,
    ) -> Result<HostedConnection> {
        self.reply_ipc_result(result, deadline).await
    }
    pub(crate) fn take_external(&mut self) -> Option<super::admission::external::ExternalCall> {
        self.external.take()
    }
    pub(crate) fn take_subscribe(&mut self) -> Option<crate::events::AdmittedSubscribe> {
        self.subscribe.take()
    }
    pub(crate) async fn reply_external(
        self,
        result: Result<OperationOutput>,
        deadline: &Deadline,
    ) -> Result<HostedConnection> {
        self.reply_ipc_result(result, deadline).await
    }
    async fn reply_ipc_result(
        mut self,
        result: Result<impl Into<IpcResult>>,
        deadline: &Deadline,
    ) -> Result<HostedConnection> {
        let result = match result {
            Ok(value) => value.into(),
            Err(error) => IpcResult::Error(envelope(&error)?),
        };
        let mut response = IpcResponse {
            version: se_types::API_VERSION,
            request_id: self.request_id,
            generation: self.connection.connection.negotiated().generation,
            result,
        };
        if let Err(error) = crate::client::wire::encode_response(
            &response,
            self.connection
                .connection
                .negotiated()
                .maximum_reply_bytes
                .get() as usize,
        ) {
            response.result = IpcResult::Error(envelope(&error)?);
        }
        self.connection
            .connection
            .reply(&response, deadline)
            .await?;
        Ok(self.connection)
    }
    pub fn take_call(&mut self) -> Result<RoutedCall> {
        self.call
            .take()
            .ok_or_else(|| SeError::invalid("admitted exchange", "one owned call consumer"))?
    }

    /// The original id/API/G are taken from the admitted exchange. A complete
    /// response is budgeted and written once; an incomplete write consumes it.
    pub async fn reply(
        self,
        output: Result<ExecutedCall>,
        deadline: &Deadline,
    ) -> Result<HostedConnection> {
        self.reply_with_error(output, deadline, None).await
    }
    pub(crate) async fn reply_draining(
        self,
        output: Result<ExecutedCall>,
        deadline: &Deadline,
    ) -> Result<HostedConnection> {
        match deadline.remaining() {
            Ok(_) => self.reply(output, deadline).await,
            Err(expired) => {
                // Report known finish facts using the existing finite transport
                // cleanup allowance; neither execution nor storage is renewed.
                self.reply_with_error(output, &super::shutdown::cleanup_deadline()?, Some(expired))
                    .await
            }
        }
    }
    async fn reply_with_error(
        self,
        output: Result<ExecutedCall>,
        deadline: &Deadline,
        unavailable: Option<SeError>,
    ) -> Result<HostedConnection> {
        // An execution error already carries its authoritative outcome. Only a
        // completed output needs conversion when the shutdown budget expired.
        let unavailable = output.as_ref().ok().and(unavailable);
        let mut connection = self.connection;
        let committed = output
            .as_ref()
            .ok()
            .and_then(|completed| completed.committed.clone());
        let capture_keys = output
            .as_ref()
            .ok()
            .map(|completed| completed.capture_keys.clone())
            .unwrap_or_default();
        let capture_events: Vec<_> = output
            .as_ref()
            .ok()
            .into_iter()
            .flat_map(|completed| &completed.capture_commits)
            .map(|commit| commit.event_id.clone())
            .collect();
        let supports_atlas_ask = connection
            .connection
            .client_supports(crate::CAPABILITY_ATLAS_ASK);
        let result = match output {
            Ok(mut completed) => {
                if !supports_atlas_ask {
                    crate::ipc::downgrade_legacy_atlas_output(&mut completed.output);
                }
                completed.host_phases.admission = self.admission;
                completed.host_phases.admitted_to_encode_us =
                    Some(timings::micros(self.admitted_at.elapsed()));
                encode_executed(completed).map(|o| IpcResult::Output(Box::new(o)))
            }
            Err(error) => {
                let error = crate::ipc::downgrade_legacy_atlas_error(error, supports_atlas_ask);
                envelope(&error).map(IpcResult::Error)
            }
        };
        let response_error = |error: SeError| {
            let error = committed
                .as_ref()
                .map_or(error.body.clone().into(), |known| {
                    known.response_error(error)
                });
            if !capture_events.is_empty() {
                SeError::new(se_types::Detail::CaptureIncomplete(
                    se_types::details::CaptureIncomplete {
                        committed_events: capture_events.clone(),
                        natural_keys: capture_keys.clone(),
                        reason: error.to_string(),
                    },
                ))
                .with_cause(error)
            } else {
                error
            }
        };
        let result = match (result, unavailable) {
            (_, Some(expired)) => IpcResult::Error(envelope(&response_error(expired))?),
            (Ok(result), None) => result,
            (Err(error), None) => IpcResult::Error(envelope(&response_error(error))?),
        };
        let mut response = IpcResponse {
            version: se_types::API_VERSION,
            request_id: self.request_id,
            generation: connection.connection.negotiated().generation,
            result,
        };
        // Encode/validate before consuming the channel. A known commit whose
        // output exceeds its negotiated budget still receives a typed key error.
        if let Err(error) = crate::client::wire::encode_response(
            &response,
            connection.connection.negotiated().maximum_reply_bytes.get() as usize,
        ) {
            response.result = IpcResult::Error(envelope(&response_error(error))?);
        }
        connection.connection.reply(&response, deadline).await?;
        Ok(connection)
    }
}
enum RouteChoice {
    Adopt(Box<crate::adoption::NativeCall>),
    #[cfg(feature = "remote")]
    Owner(Box<crate::remote::OwnerCall>),
    Core(Box<RoutedCall>),
    External(Box<super::admission::external::ExternalCall>),
    Subscribe(Box<crate::events::AdmittedSubscribe>),
}
/// The authenticated frame fields shared by the terminal-scoped routes.
/// Each resolves to its own call kind and never reaches the core decoder.
struct RouteScope<'a> {
    context: &'a AdmissionContext,
    connection: &'a HostedConnection,
    authority: Option<&'a PresentedAuthority>,
    presence: Option<&'a crate::client::presence::OwnerPresence>,
    cli_selections: bool,
}
impl RouteScope<'_> {
    /// An adopted provider frame carries no CLI selectors and no presence claim.
    fn adopt(&self, input: crate::adoption::Input) -> Result<RouteChoice> {
        if self.cli_selections || self.presence.is_some() {
            return Err(SeError::invalid(
                "adoption scope",
                "no CLI selectors or human presence claims",
            ));
        }
        let call = self.context.adoption(
            self.connection.connection.peer(),
            self.connection.connection.connection_authority(),
            self.authority,
            &self.connection.grant,
            input,
        )?;
        Ok(RouteChoice::Adopt(Box::new(call)))
    }
    #[cfg(feature = "remote")]
    fn owner(&self, input: crate::remote::OwnerInput) -> Result<RouteChoice> {
        input.validate()?;
        if self.cli_selections {
            return Err(SeError::invalid(
                "remote Owner scope",
                "registry control without local project selection",
            ));
        }
        let owner = self.context.remote_owner(
            self.connection.connection.peer(),
            self.connection.connection.connection_authority(),
            self.authority,
            &self.connection.grant,
            self.presence,
            input.requires_terminal(),
        )?;
        Ok(RouteChoice::Owner(Box::new(crate::remote::OwnerCall {
            owner,
            input,
        })))
    }
}

fn route(
    context: &AdmissionContext,
    connection: &HostedConnection,
    wire: crate::IpcEnvelope,
    execution: &ExecutionContext,
    deadline: Deadline,
    admitted_at: Instant,
) -> Result<RouteChoice> {
    let scoped = RouteScope {
        context,
        connection,
        authority: wire.authority.as_ref(),
        presence: wire.presence.as_ref(),
        cli_selections: wire.cli_selections.is_some(),
    };
    if !matches!(wire.request, IpcRequest::Operation(_)) {
        AdmissionContext::refuse_act_as_off_operation(wire.cli_selections.as_ref())?;
    }
    let (raw, hook) = match wire.request {
        IpcRequest::Adopt(input) => return scoped.adopt(input),
        #[cfg(feature = "remote")]
        IpcRequest::RemoteOwner(input) => return scoped.owner(*input),
        IpcRequest::External(input) => {
            let call = context.admit_external(
                connection.connection.peer(),
                connection.connection.connection_authority(),
                wire.authority.as_ref(),
                &connection.grant,
                wire.presence.as_ref(),
                *input,
            )?;
            return Ok(RouteChoice::External(Box::new(call)));
        }
        IpcRequest::Subscribe(input) => {
            let call = crate::events::admit::admit_subscribe(
                context,
                crate::events::admit::SubscribeIngress {
                    peer: connection.connection.peer(),
                    connection: connection.connection.connection_authority(),
                    override_authority: wire.authority.as_ref(),
                    grant: &connection.grant,
                    presence: wire.presence.as_ref(),
                    negotiated_max_bytes: connection
                        .connection
                        .negotiated()
                        .maximum_reply_bytes
                        .get(),
                },
                *input,
            )?;
            return Ok(RouteChoice::Subscribe(Box::new(call)));
        }
        IpcRequest::Operation(raw) => {
            if raw.name == "hook.claude" {
                return Err(SeError::invalid(
                    "Claude hook",
                    "the fixed native Hook frame with its bounded payload",
                ));
            }
            (raw, None)
        }
        IpcRequest::Hook(hook) => {
            let event = match hook.kind {
                crate::ClaudeHookKind::SessionStart => "session-start",
                crate::ClaudeHookKind::Prompt => "prompt",
                crate::ClaudeHookKind::Stop => "stop",
                crate::ClaudeHookKind::StopFailure => "stop-failure",
            };
            (
                crate::RawOperation {
                    name: "hook.claude".into(),
                    arguments: serde_json::json!({"event":event}),
                    key: None,
                },
                Some(hook),
            )
        }
    };
    let planner = super::planning::Planner::new(execution);
    let call = context.with_operation(
        (
            connection.connection.peer(),
            connection.connection.connection_authority(),
        ),
        wire.authority.as_ref(),
        &connection.grant,
        raw,
        super::admission::OperationMetadata {
            selections: wire.cli_selections,
            presence: wire.presence,
        },
        |phase, mut admitted| {
            // A guest's folder chose its project; it says the checkout too.
            if let PresentedAuthority::GuestBootstrap(folder) =
                connection.connection.connection_authority()
            {
                admitted.selections.get_or_insert_default().folder = Some(folder.clone());
            }
            prepare_route(planner, phase, admitted, hook, Some(admitted_at), deadline)
        },
    )?;
    Ok(RouteChoice::Core(Box::new(call)))
}

fn prepare_route(
    planner: super::planning::Planner,
    phase: se_store::ReadPhase,
    mut admitted: HostedCall,
    hook: Option<crate::ClaudeHookInput>,
    admitted_at: Option<Instant>,
    deadline: Deadline,
) -> Result<RoutedCall> {
    if let Some(admitted_at) = admitted_at
        && let Some(se_core::ops::AnyOp::AtlasAugment(input)) = admitted.input.as_op_mut()
    {
        input.deadline = Some(admitted_at + se_core::ops::atlas_hook::HOOK_HOST_BUDGET);
    }
    // Long polls, host-composed operations and pinned-source capture retain
    // their specialized fresh checks. None may carry this finite pin across awaits.
    let deferred = planner.defers(&admitted)
        || hook.is_some()
        || crate::harness_setup::live::needs_reload(&admitted.input, &admitted.admission)
        || admitted.selections.as_ref().is_some_and(|s| s.mail_follow)
        || matches!(admitted.input.as_op(), Some(op) if op.runs_outside_planner());
    if deferred {
        super::executor::close_read(
            Ok(RoutedCall::Deferred {
                admitted: Box::new(admitted),
                hook: hook.map(Box::new),
            }),
            phase.close(),
        )
    } else {
        planner
            .prepare(phase, admitted, deadline)
            .map(RoutedCall::Prepared)
    }
}

/// The one completed-output encoding shared by IPC and loopback MCP replies.
pub(crate) fn encode_executed(completed: ExecutedCall) -> Result<OperationOutput> {
    let output = match completed.write_timings {
        Some(measured) => {
            let timings = se_core::ops::ReceiptWriteTimings::from_store(&measured);
            timings.validate()?;
            completed.output.with_write_timings(timings)
        }
        None => completed.output,
    }
    .with_capture_commits(completed.capture_commits)?
    .with_host_phases(completed.host_phases);
    let schema = output.family().schema();
    let value = serde_json::to_value(output)
        .map_err(|e| se_core::scope::unreadable("core output encoding", &e.to_string()))?;
    let window = value
        .get("window")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|_| SeError::invalid("core output window", "the canonical complete Window"))?;
    Ok(OperationOutput {
        schema,
        value,
        window,
    })
}
pub(super) fn envelope(error: &SeError) -> Result<ErrorEnvelope> {
    ErrorEnvelope::new(error.body.clone(), &RenderCx::default())
}
impl HostedRouter {
    /// Loopback MCP: admit on the blocking pool exactly as IPC does, then run
    /// the same executor. A known commit survives a later encoding failure.
    pub(crate) async fn mcp_call(
        &self,
        secret: std::sync::Arc<se_types::Secret>,
        operation: se_core::ops::AnyOp,
        deadline: &Deadline,
    ) -> Result<OperationOutput> {
        let admitted_at = Instant::now();
        self.check_open()?;
        let context = self.context.clone();
        let execution = self.execution.clone();
        let request_deadline = deadline.clone();
        let fenced = std::sync::Arc::clone(&self.fenced);
        let (call, admission) =
            timings::blocking(&self.execution.blocking, Mode::Owned, deadline, move || {
                if fenced.load(std::sync::atomic::Ordering::Acquire) {
                    return Err(SeError::invalid(
                        "host admission",
                        "a call admitted before its drain fence",
                    ));
                }
                let planner = super::planning::Planner::new(&execution);
                context.with_mcp_call(&secret, operation, |phase, admitted| {
                    prepare_route(planner, phase, admitted, None, None, request_deadline)
                })
            })
            .await?;
        let mut completed = self.execute_call(call, deadline).await?;
        completed.host_phases.admission = Some(admission);
        completed.host_phases.admitted_to_encode_us = Some(timings::micros(admitted_at.elapsed()));
        let committed = completed.committed.clone();
        encode_executed(completed).map_err(|error| match committed {
            Some(known) => known.response_error(error),
            None => error,
        })
    }
    pub(crate) async fn mcp_principal(
        &self,
        secret: std::sync::Arc<se_types::Secret>,
        deadline: &Deadline,
    ) -> Result<crate::mcp::McpPrincipal> {
        self.check_open()?;
        let context = self.context.clone();
        self.execution
            .blocking
            .run_owned(deadline, move || context.mcp_principal(&secret))
            .await
    }
    pub(crate) async fn check_session(
        &self,
        secret: std::sync::Arc<se_types::Secret>,
        deadline: &Deadline,
    ) -> Result<()> {
        self.check_open()?;
        let context = self.context.clone();
        self.execution
            .blocking
            .run_owned(deadline, move || context.check_session(&secret))
            .await
    }
    pub(crate) fn response_limit(&self) -> std::num::NonZeroU32 {
        self.response_bytes
    }
    /// The loopback MCP port a launch writes into its provider's MCP config.
    pub fn http_port(&self) -> Option<u16> {
        self.http_port.get().copied()
    }
}
