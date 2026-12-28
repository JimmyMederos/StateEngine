//! Shared absolute time/cancellation bounds. Native lease/channel operations
//! receive the same deadline; reconnect never renews a request's clock.
use crate::client::ClientOptions;
use se_types::{Result, SeError};
use std::time::{Duration, Instant};

mod follow;

const COLD_HELLO_ATTEMPTS: usize = 3;
const COLD_HELLO_PAUSE: Duration = Duration::from_millis(50);
pub use se_harness::{
    CALL_TIMEOUT, CLIENT_PEER_PROOF_TIMEOUT, Deadline, HELLO_TIMEOUT, IDLE_TIMEOUT,
    LIFECYCLE_TIMEOUT, LONG_POLL_TIMEOUT, PEER_PROOF_TIMEOUT, WRITE_TIMEOUT,
};

pub use se_harness::deadline::{CLIENT_LAUNCH_TIMEOUT, COLD_HELLO_BUDGET, LAUNCH_TIMEOUT};

/// Only untyped wire requests and lost-reply recovery use operation names.
pub(crate) fn is_launch(name: &str) -> bool {
    se_core::ops::client::LAUNCH_NAMES.contains(&name)
}

pub(crate) fn launch_request(request: &crate::IpcRequest) -> bool {
    matches!(request, crate::IpcRequest::Operation(op) if is_launch(&op.name))
}

#[cfg(unix)]
type NativeStream = se_proc::native_ipc::NativeUnixStream;
#[cfg(windows)]
type NativeStream = se_proc::native_ipc::NativePipeStream;
pub enum ClientCredential {
    Machine(se_types::Secret),
    Session(se_types::Secret),
    Launch(se_types::Secret),
    GuestBootstrap(se_types::NativePath),
    SessionBootstrap(se_types::Secret),
    ExternalClaim(Box<crate::external::ExternalClaimBootstrap>),
    ExternalSession(se_types::Secret),
}
impl ClientCredential {
    fn for_renewal(&self) -> Result<Self> {
        Ok(match self {
            Self::Machine(key) => Self::Machine(se_types::Secret::new(key.expose().to_vec())?),
            Self::Session(key) => Self::Session(se_types::Secret::new(key.expose().to_vec())?),
            Self::Launch(key) => Self::Launch(se_types::Secret::new(key.expose().to_vec())?),
            Self::GuestBootstrap(cwd) => Self::GuestBootstrap(cwd.clone()),
            Self::SessionBootstrap(key) => {
                Self::SessionBootstrap(se_types::Secret::new(key.expose().to_vec())?)
            }
            Self::ExternalClaim(claim) => Self::ExternalClaim(claim.clone()),
            Self::ExternalSession(key) => {
                Self::ExternalSession(se_types::Secret::new(key.expose().to_vec())?)
            }
        })
    }
}
/// One `se.runtime.stop/v1` request before the channel binds it to this peer.
pub struct StopRequest {
    pub key: se_types::IdempotencyKey,
    pub deadline_at: se_types::UnixMicros,
    /// Refuse, naming each one, while anything is live in the host.
    pub if_idle: bool,
}
/// Observable transport progress for keyed callers. A validated error reply is
/// authoritative too; only a post-send failure without a reply is uncertain.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ExchangeProgress {
    #[default]
    NotSent,
    SendAttempted,
    ReplyReceived,
}
/// Mutable borrowing permits one outstanding request. Any incomplete exchange
/// consumes the channel; a caller must rediscover and retain its operation key.
pub struct BlockingConnection {
    stream: Option<NativeStream>,
    hello: crate::ServerHello,
    endpoint: crate::EndpointRecord,
    credential: ClientCredential,
    maximum_reply_bytes: std::num::NonZeroU32,
    last_activity: Instant,
    issued_at: Instant,
    renew_needed: bool,
    client_capabilities: Option<Vec<String>>,
}
pub(crate) fn native_error(cause: se_proc::native_ipc::IpcNativeError) -> SeError {
    let detail = match cause.code {
        se_proc::native_ipc::IpcNativeErrorCode::Cancelled => {
            se_types::Detail::Cancelled(se_types::details::Cancelled {
                op: "local IPC".into(),
            })
        }
        _ => se_types::Detail::IpcUnavailable(se_types::details::IpcUnavailable {
            endpoint: "protected local endpoint".into(),
            reason: format!(
                "{cause}; restore native access or rediscover the protected live endpoint, then retry the original request key"
            ),
        }),
    };
    let mut error = SeError::new(detail);
    if cause.code == se_proc::native_ipc::IpcNativeErrorCode::PeerChanged {
        error.body = error.body.with_retry(se_types::Retry::AfterReread);
    }
    error.with_cause(cause)
}
fn is_handshake_timeout(error: &SeError) -> bool {
    use std::error::Error as _;
    if matches!(error.body.detail(), se_types::Detail::DeadlineExceeded(_)) {
        return true;
    }
    let Some(source) = error.source() else {
        return false;
    };
    if let Some(io_error) = source.downcast_ref::<std::io::Error>() {
        return matches!(
            io_error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        );
    }
    source
        .downcast_ref::<se_proc::native_ipc::IpcNativeError>()
        .is_some_and(|native| native.code == se_proc::native_ipc::IpcNativeErrorCode::TimedOut)
}
fn warmup_timeout_error(
    cause: SeError,
    attempts: usize,
    elapsed: Duration,
    warmup_budget: Duration,
) -> SeError {
    let attempt_budget = CLIENT_PEER_PROOF_TIMEOUT
        .saturating_add(HELLO_TIMEOUT)
        .min(warmup_budget);
    SeError::new(se_types::Detail::IpcUnavailable(
        se_types::details::IpcUnavailable {
            endpoint: "protected local endpoint".into(),
            reason: format!(
                "cold IPC handshake timed out after {attempts} attempt(s) ({}ms elapsed, {}ms/attempt, {}ms warm-up budget): {cause}",
                elapsed.as_millis(),
                attempt_budget.as_millis(),
                warmup_budget.as_millis(),
            ),
        },
    ))
    .with_cause(cause)
}
fn native_connect(
    endpoint: &crate::EndpointRecord,
    deadline: &Deadline,
    stop: bool,
) -> Result<NativeStream> {
    deadline.remaining()?;
    #[cfg(unix)]
    let stream = match &endpoint.address {
        crate::IpcEndpoint::UnixSocket(path) => {
            NativeStream::connect(&path.to_local()?, deadline.native_bound())
                .map_err(native_error)?
        }
        _ => return Err(SeError::invalid("IPC endpoint", "a local Unix socket")),
    };
    #[cfg(windows)]
    let stream = match &endpoint.address {
        crate::IpcEndpoint::WindowsPipe(name) => {
            NativeStream::connect(std::ffi::OsStr::new(name), deadline.native_bound())
                .map_err(native_error)?
        }
        _ => return Err(SeError::invalid("IPC endpoint", "a local Windows pipe")),
    };
    if stop {
        se_proc::native_ipc::verify_ipc_stop_server(
            stream.channel(),
            &endpoint.epoch.owner,
            &deadline.native_bound(),
        )
        .map_err(native_error)?;
    } else {
        crate::NativeIpcPlatform.verify_server_bounded(
            stream.channel(),
            endpoint,
            &deadline.native_bound(),
        )?;
    }
    deadline.remaining()?;
    Ok(stream)
}
impl crate::client::BlockingIpcClient {
    pub fn connect_authenticated(
        endpoint: &crate::EndpointRecord,
        credential: ClientCredential,
        maximum_reply_bytes: std::num::NonZeroU32,
        options: &ClientOptions,
    ) -> Result<BlockingConnection> {
        let budget = Deadline::from_options(options)?;
        Self::connect_before(
            endpoint,
            credential,
            maximum_reply_bytes,
            options,
            &budget,
            None,
        )
    }
    /// Connect and opt in to `ServerHello` capability negotiation (`package_version`,
    /// `store_id`, `capabilities`). Omitting capability negotiation preserves rolling-upgrade
    /// compatibility with older hosts whose handshake rejects unknown fields.
    pub fn connect_authenticated_with_capabilities(
        endpoint: &crate::EndpointRecord,
        credential: ClientCredential,
        maximum_reply_bytes: std::num::NonZeroU32,
        options: &ClientOptions,
        client_capabilities: Vec<String>,
    ) -> Result<BlockingConnection> {
        let budget = Deadline::from_options(options)?;
        Self::connect_before(
            endpoint,
            credential,
            maximum_reply_bytes,
            options,
            &budget,
            Some(client_capabilities),
        )
    }
    /// Connect negotiating `client_capabilities` when the host accepts them,
    /// falling back to a legacy hello without capabilities if an older host
    /// refuses the unknown handshake field.
    pub fn connect_authenticated_preferring_capabilities(
        endpoint: &crate::EndpointRecord,
        credential: ClientCredential,
        maximum_reply_bytes: std::num::NonZeroU32,
        options: &ClientOptions,
        client_capabilities: Vec<String>,
    ) -> Result<BlockingConnection> {
        let budget = Deadline::from_options(options)?;
        match Self::connect_before(
            endpoint,
            credential.for_renewal()?,
            maximum_reply_bytes,
            options,
            &budget,
            Some(client_capabilities),
        ) {
            Ok(conn) => Ok(conn),
            Err(error) if error.class() == se_types::Class::Usage => Self::connect_before(
                endpoint,
                credential,
                maximum_reply_bytes,
                options,
                &budget,
                None,
            ),
            Err(error) => Err(error),
        }
    }
    /// Cold-start handshake with bounded retry on handshake timeouts only.
    /// Absent endpoints, auth refusals and cancellations still fail immediately.
    pub fn connect_cold_authenticated(
        endpoint: &crate::EndpointRecord,
        credential: ClientCredential,
        maximum_reply_bytes: std::num::NonZeroU32,
        options: &ClientOptions,
    ) -> Result<BlockingConnection> {
        let budget = Deadline::from_lifecycle_options(options)?;
        let warmup = budget.stage(COLD_HELLO_BUDGET)?;
        let warmup_budget = warmup.budget();
        let started = Instant::now();
        let mut attempt = 0usize;
        loop {
            attempt += 1;
            match Self::connect_before(
                endpoint,
                credential.for_renewal()?,
                maximum_reply_bytes,
                options,
                &warmup,
                None,
            ) {
                Ok(connection) => return Ok(connection),
                Err(error) if !is_handshake_timeout(&error) => return Err(error),
                Err(error) => {
                    if attempt < COLD_HELLO_ATTEMPTS
                        && let Ok(remaining) = warmup.remaining()
                    {
                        std::thread::sleep(remaining.min(COLD_HELLO_PAUSE));
                        continue;
                    }
                    return Err(warmup_timeout_error(
                        error,
                        attempt,
                        started.elapsed(),
                        warmup_budget,
                    )
                    .with_committed(se_types::ErrorCommitted::No));
                }
            }
        }
    }
    fn connect_before(
        endpoint: &crate::EndpointRecord,
        credential: ClientCredential,
        maximum_reply_bytes: std::num::NonZeroU32,
        options: &ClientOptions,
        budget: &Deadline,
        client_capabilities: Option<Vec<String>>,
    ) -> Result<BlockingConnection> {
        // Handshake errors always precede any request transmission.
        Self::connect_before_inner(
            endpoint,
            credential,
            maximum_reply_bytes,
            options,
            budget,
            client_capabilities,
        )
        .map_err(|error| error.with_committed(se_types::ErrorCommitted::No))
    }
    fn connect_before_inner(
        endpoint: &crate::EndpointRecord,
        credential: ClientCredential,
        maximum_reply_bytes: std::num::NonZeroU32,
        options: &ClientOptions,
        budget: &Deadline,
        client_capabilities: Option<Vec<String>>,
    ) -> Result<BlockingConnection> {
        use super::{auth, wire};
        // Start before the handshake: the server cannot begin its idle clock
        // earlier, even if this process is paused while receiving its reply.
        let last_activity = Instant::now();
        budget.remaining()?;
        if matches!(&credential, ClientCredential::Machine(_)) {
            // Cold local file I/O belongs to the caller's original request
            // budget, before a connection holds a server handshake slot. The
            // hello below reobserves native identity through the warmed cache.
            se_proc::native_ipc::observe_ipc_self_bounded(&budget.native_bound())
                .map_err(native_error)?;
        }
        let proof_deadline = budget.stage(CLIENT_PEER_PROOF_TIMEOUT)?;
        let mut stream = native_connect(endpoint, &proof_deadline, false)?;
        let bytes =
            wire::read_payload_bounded(&mut stream, wire::MAX_ENDPOINT_BYTES, &proof_deadline)?;
        let challenge = auth::decode_challenge(bytes.as_bytes(), endpoint)?;
        let deadline = budget.stage(HELLO_TIMEOUT)?;
        if challenge.version != se_types::API_VERSION {
            return Err(SeError::new(se_types::Detail::ApiVersionUnsupported(
                se_types::details::ApiVersionUnsupported {
                    client: format!(
                        "{}.{}",
                        se_types::API_VERSION.major,
                        se_types::API_VERSION.minor
                    ),
                    host: format!("{}.{}", challenge.version.major, challenge.version.minor),
                },
            )));
        }
        let authority = match &credential {
            ClientCredential::Machine(key) => {
                let peer = se_proc::native_ipc::observe_ipc_self_bounded(&deadline.native_bound())
                    .map_err(native_error)?;
                let nonce = auth::fresh_nonce()?;
                let mac = auth::create_owner_mac(
                    key,
                    auth::ProofDomain::Owner,
                    &challenge,
                    &nonce,
                    &peer.binding(),
                )?;
                crate::PresentedAuthority::OwnerProof { nonce, mac }
            }
            ClientCredential::Session(token) => {
                crate::PresentedAuthority::Session(se_types::Secret::new(token.expose().to_vec())?)
            }
            ClientCredential::Launch(token) => {
                crate::PresentedAuthority::Launch(se_types::Secret::new(token.expose().to_vec())?)
            }
            ClientCredential::GuestBootstrap(cwd) => {
                crate::PresentedAuthority::GuestBootstrap(cwd.clone())
            }
            ClientCredential::SessionBootstrap(token) => {
                crate::PresentedAuthority::SessionBootstrap(se_types::Secret::new(
                    token.expose().to_vec(),
                )?)
            }
            ClientCredential::ExternalClaim(claim) => {
                crate::PresentedAuthority::ExternalClaim(claim.clone())
            }
            ClientCredential::ExternalSession(token) => crate::PresentedAuthority::ExternalSession(
                se_types::Secret::new(token.expose().to_vec())?,
            ),
        };
        let sent = crate::ClientHello {
            version: se_types::API_VERSION,
            expected_generation: options.expected_generation,
            maximum_reply_bytes,
            authority,
            client_capabilities: client_capabilities.clone(),
        };
        deadline.remaining()?;
        wire::write_frame_bounded(&mut stream, &auth::encode_client_hello(&sent)?, &deadline)?;
        let bytes = wire::read_payload_bounded(&mut stream, wire::MAX_ENDPOINT_BYTES, &deadline)?;
        let hello = auth::decode_server_hello(bytes.as_bytes(), &sent, &challenge)?;
        deadline.remaining()?;
        Ok(BlockingConnection {
            stream: Some(stream),
            hello,
            endpoint: endpoint.clone(),
            credential,
            maximum_reply_bytes,
            last_activity,
            issued_at: last_activity,
            renew_needed: false,
            client_capabilities,
        })
    }
    /// Recover credentials only from a verified native host connection.
    pub fn rebind(
        endpoint: &crate::EndpointRecord,
        options: &ClientOptions,
        project_id: se_types::ProjectId,
        agent_id: se_types::AgentId,
        control_endpoint: String,
    ) -> Result<super::rebind::RebindReply> {
        use super::{auth, rebind, wire};
        if options
            .expected_generation
            .is_some_and(|g| g != endpoint.generation)
        {
            return Err(SeError::invalid(
                "rebind generation",
                "the exact discovered runtime generation",
            ));
        }
        let deadline = Deadline::from_options(options)?;
        let proof = deadline.stage(CLIENT_PEER_PROOF_TIMEOUT)?;
        let mut stream = native_connect(endpoint, &proof, false)?;
        let bytes = wire::read_payload_bounded(&mut stream, wire::MAX_ENDPOINT_BYTES, &proof)?;
        auth::decode_challenge(bytes.as_bytes(), endpoint)?;
        let hello = deadline.stage(HELLO_TIMEOUT)?;
        let request = rebind::RebindRequest {
            project_id,
            agent_id,
            expected_epoch: endpoint.epoch.clone(),
            generation: endpoint.generation,
            control_endpoint,
        };
        wire::write_frame_bounded(&mut stream, &rebind::encode_request(&request)?, &hello)?;
        let bytes = wire::read_payload_bounded(&mut stream, wire::MAX_ENDPOINT_BYTES, &deadline)?;
        let reply = rebind::decode_reply(bytes.as_bytes())?;
        if reply.project != request.project_id || reply.agent != request.agent_id {
            return Err(SeError::invalid(
                "rebind reply",
                "the selected project and agent",
            ));
        }
        Ok(reply)
    }

    /// This fixed control is usable across operation API versions. It never
    /// retries, invents a new key, kills by PID, or equates endpoint loss to stop.
    pub fn stop(
        endpoint: &crate::EndpointRecord,
        machine_key: &se_types::Secret,
        key: se_types::IdempotencyKey,
        deadline_at: se_types::UnixMicros,
        options: &ClientOptions,
    ) -> Result<super::endpoint::RuntimeStopReply> {
        let request = StopRequest {
            key,
            deadline_at,
            if_idle: false,
        };
        Self::request_stop(endpoint, machine_key, request, options)
    }
    /// Ask the host to stop, or with `if_idle` to refuse while anything is live.
    pub fn request_stop(
        endpoint: &crate::EndpointRecord,
        machine_key: &se_types::Secret,
        StopRequest {
            key,
            deadline_at,
            if_idle,
        }: StopRequest,
        options: &ClientOptions,
    ) -> Result<super::endpoint::RuntimeStopReply> {
        use super::{auth, endpoint as codec, wire};
        if options
            .expected_generation
            .is_some_and(|g| g != endpoint.generation)
        {
            return Err(SeError::invalid(
                "stop generation",
                "the exact expected discovered generation",
            ));
        }
        // Stop waits for drain, including the clean-close backup of a large store.
        let deadline = Deadline::from_lifecycle_options(options)?;
        // Stop uses the same local-proof preparation as owner operation calls,
        // including when the client executable has changed since host startup.
        se_proc::native_ipc::observe_ipc_self_bounded(&deadline.native_bound())
            .map_err(native_error)?;
        let proof = deadline.stage(CLIENT_PEER_PROOF_TIMEOUT)?;
        let mut stream = native_connect(endpoint, &proof, true)?;
        let bytes = wire::read_payload_bounded(&mut stream, wire::MAX_ENDPOINT_BYTES, &proof)?;
        let challenge = auth::decode_challenge(bytes.as_bytes(), endpoint)?;
        let hello = deadline.stage(HELLO_TIMEOUT)?;
        let peer = se_proc::native_ipc::observe_ipc_self_bounded(&hello.native_bound())
            .map_err(native_error)?;
        let nonce = auth::fresh_nonce()?;
        let mac = auth::create_owner_mac(
            machine_key,
            auth::ProofDomain::RuntimeStop,
            &challenge,
            &nonce,
            &peer.binding(),
        )?;
        let request = codec::RuntimeStopRequest {
            expected_epoch: endpoint.epoch.clone(),
            generation: endpoint.generation,
            key,
            deadline_at,
            nonce,
            mac,
            if_idle,
        };
        let writing = deadline.stage(WRITE_TIMEOUT)?;
        stream.set_bound(writing.native_bound());
        wire::write_frame_bounded(&mut stream, &codec::encode_stop(&request)?, &writing)?;
        stream.set_bound(deadline.native_bound());
        let bytes =
            wire::read_payload_bounded(&mut stream, wire::DEFAULT_REPLY_BYTES as usize, &deadline)?;
        // A complete authenticated stop reply carries achieved facts even if
        // decoding finishes after the clock or a concurrent cancellation.
        codec::decode_stop_reply(
            bytes.as_bytes(),
            &request,
            wire::DEFAULT_REPLY_BYTES as usize,
        )
    }
}
impl BlockingConnection {
    /// An approved claim has received its last frame. Its dedicated channel
    /// now witnesses lease retirement or host loss, without periodic reads.
    pub fn wait_for_claim_close(self) -> Result<()> {
        let (ClientCredential::ExternalClaim(_), Some(stream)) = (self.credential, self.stream)
        else {
            return Err(SeError::invalid(
                "external seat witness",
                "an open claim channel",
            ));
        };
        let bound = Duration::from_secs(crate::external::EXTERNAL_LEASE_TTL_SECS + 60);
        match stream.wait_for_close(bound) {
            Ok(0) => Ok(()),
            Ok(_) => Err(SeError::invalid(
                "external seat witness",
                "no traffic after approval",
            )),
            Err(error) => Err(se_core::scope::unreadable(
                "external seat witness",
                &error.to_string(),
            )),
        }
    }

    pub fn negotiated(&self) -> &crate::ServerHello {
        &self.hello
    }
    /// An incomplete exchange took the channel: only rediscovery continues.
    /// A pending renewal is not consumed; the next exchange reconnects itself.
    pub fn is_consumed(&self) -> bool {
        self.stream.is_none() && !self.renew_needed
    }
    pub fn exchange(
        &mut self,
        call: crate::IpcEnvelope,
        options: &ClientOptions,
    ) -> Result<crate::OperationOutput> {
        self.exchange_with_progress(call, options, &mut ExchangeProgress::NotSent)
    }
    pub fn exchange_with_progress(
        &mut self,
        call: crate::IpcEnvelope,
        options: &ClientOptions,
        progress: &mut ExchangeProgress,
    ) -> Result<crate::OperationOutput> {
        let deadline = if launch_request(&call.request) {
            Deadline::from_launch_options(options)?
        } else {
            Deadline::from_options(options)?
        };
        self.exchange_with_deadline(call, options, deadline, progress)
    }
    #[cfg(feature = "remote")]
    pub fn exchange_remote_owner_with_progress(
        &mut self,
        call: crate::IpcEnvelope,
        options: &ClientOptions,
        progress: &mut ExchangeProgress,
    ) -> Result<crate::remote::OwnerOutput> {
        let deadline = Deadline::from_options(options)?;
        let is_bootstrap = matches!(
            &call.request,
            crate::IpcRequest::RemoteOwner(input)
                if matches!(input.as_ref(), crate::remote::OwnerInput::Bootstrap { .. })
        );
        if !is_bootstrap {
            return self
                .exchange_with_deadline(call, options, deadline, progress)
                .map(|output| crate::remote::OwnerOutput::Plain(Box::new(output)));
        }
        let (version, generation, request_id) = (call.version, call.generation, call.request_id);
        let (stream, bytes, limit) = self.exchange_payload(call, options, deadline, progress)?;
        let validated = super::wire::decode_bootstrap_response(
            bytes.as_bytes(),
            version,
            generation,
            request_id,
            limit,
        )?;
        // Restore the stream only after wire and schema validation succeed,
        // including authoritative host errors; malformed or mismatched frames drop it.
        *progress = ExchangeProgress::ReplyReceived;
        self.stream = Some(stream);
        let session = validated?;
        Ok(crate::remote::OwnerOutput::Bootstrap(Box::new(session)))
    }
    /// Bounded exchange for mail waits, external wait requests and watch pages.
    /// Ordinary RPCs must continue using `exchange` (30s `CALL_TIMEOUT` cap).
    pub fn exchange_long_poll(
        &mut self,
        call: crate::IpcEnvelope,
        options: &ClientOptions,
    ) -> Result<crate::OperationOutput> {
        self.exchange_long_poll_with_progress(call, options, &mut ExchangeProgress::NotSent)
    }
    pub fn exchange_long_poll_with_progress(
        &mut self,
        call: crate::IpcEnvelope,
        options: &ClientOptions,
        progress: &mut ExchangeProgress,
    ) -> Result<crate::OperationOutput> {
        let deadline = match &call.request {
            crate::IpcRequest::Operation(op)
                if matches!(op.name.as_str(), "client.watch" | "remote.watch") =>
            {
                Deadline::from_long_poll_options(options)?.stage(CALL_TIMEOUT + WRITE_TIMEOUT)?
            }
            // A mail wait holds its call open for the whole requested wait.
            crate::IpcRequest::Operation(op) if op.name == se_core::ops::MessageWait::META.name => {
                Deadline::from_long_poll_options(options)?
            }
            crate::IpcRequest::External(req)
                if matches!(
                    req.as_ref(),
                    crate::external::ExternalRequest::ClaimWait { .. }
                        | crate::external::ExternalRequest::MailWait { .. }
                ) =>
            {
                Deadline::from_long_poll_options(options)?
            }
            _ => {
                return Err(SeError::invalid(
                    "IPC long-poll call",
                    "a mail wait, external wait or watch request",
                ));
            }
        };
        self.exchange_with_deadline(call, options, deadline, progress)
    }
    /// Bounded exchange for forgetting only, which rewrites the store and
    /// replaces its backups: capped at `LIFECYCLE_TIMEOUT`, not `CALL_TIMEOUT`.
    pub fn exchange_erasure_with_progress(
        &mut self,
        call: crate::IpcEnvelope,
        options: &ClientOptions,
        progress: &mut ExchangeProgress,
    ) -> Result<crate::OperationOutput> {
        if !is_erasure(&call.request) {
            return Err(SeError::invalid(
                "IPC erasure call",
                "a store.forget operation",
            ));
        }
        let deadline = Deadline::from_lifecycle_options(options)?;
        self.exchange_with_deadline(call, options, deadline, progress)
    }
    fn exchange_with_deadline(
        &mut self,
        call: crate::IpcEnvelope,
        options: &ClientOptions,
        deadline: Deadline,
        progress: &mut ExchangeProgress,
    ) -> Result<crate::OperationOutput> {
        let (version, generation, request_id) = (call.version, call.generation, call.request_id);
        let (stream, bytes, limit) = self.exchange_payload(call, options, deadline, progress)?;
        let response =
            super::wire::decode_response(bytes.as_bytes(), version, generation, request_id, limit)?;
        // Restore the stream only after wire validation succeeds, including
        // authoritative host errors; malformed or mismatched frames drop it.
        *progress = ExchangeProgress::ReplyReceived;
        self.stream = Some(stream);
        match response.result {
            crate::IpcResult::Output(output) => Ok(*output),
            #[cfg(feature = "remote")]
            crate::IpcResult::Bootstrap(_) => {
                Err(SeError::invalid("IPC response", "plain operation output"))
            }
            crate::IpcResult::Error(error) => {
                Err(error.body().clone().with_committed(error.committed).into())
            }
        }
    }
    fn exchange_payload(
        &mut self,
        mut call: crate::IpcEnvelope,
        options: &ClientOptions,
        deadline: Deadline,
        progress: &mut ExchangeProgress,
    ) -> Result<(NativeStream, super::wire::WireBytes, usize)> {
        *progress = ExchangeProgress::NotSent;
        use super::wire;
        if call.version != self.hello.version
            || call.generation != self.hello.generation
            || options
                .expected_generation
                .is_some_and(|g| g != self.hello.generation)
        {
            return Err(SeError::invalid(
                "IPC call",
                "the exact negotiated API and generation",
            ));
        }
        let bound = if let Some(crate::PresentedAuthority::Lease(secret)) = &call.authority {
            let guest = self.hello.lease.as_ref().ok_or_else(|| {
                SeError::invalid("guest connection", "the ticket issued to this channel")
            })?;
            if secret.expose() != guest.secret.expose() {
                return Err(SeError::invalid(
                    "guest credential",
                    "the ticket issued to this channel",
                ));
            }
            Some((
                guest.project.clone(),
                guest.agent.clone(),
                guest.session.clone(),
            ))
        } else {
            None
        };
        // Refuse malformed or oversized calls before reconnecting or sending.
        let mut frame = wire::encode_call_for_peer(self.hello.capabilities.as_deref(), &mut call)?;
        // Renew before the first send, allowing the whole write stage before
        // the server's idle expiry. Never retry an incomplete exchange: its
        // operation may already have committed, with or without a reply.
        if self.renew_needed
            || self.hello.lease.as_ref().is_some_and(|guest| {
                self.issued_at.elapsed().saturating_add(WRITE_TIMEOUT)
                    >= Duration::from_millis(guest.lifetime_ms)
            })
            || (self.stream.is_some()
                && self.last_activity.elapsed().saturating_add(WRITE_TIMEOUT) >= IDLE_TIMEOUT)
        {
            // A failed renewal sent no operation and can be attempted on the
            // next call. This is distinct from a consumed incomplete exchange.
            self.renew_needed = true;
            drop(self.stream.take());
            *self = crate::client::BlockingIpcClient::connect_before(
                &self.endpoint,
                self.credential.for_renewal()?,
                self.maximum_reply_bytes,
                options,
                &deadline,
                self.client_capabilities.clone(),
            )?;
        }
        if matches!(call.authority, Some(crate::PresentedAuthority::Lease(_))) {
            let guest = self.hello.lease.as_ref().ok_or_else(|| {
                SeError::invalid("guest connection", "a current channel-bound ticket")
            })?;
            if Some((&guest.project, &guest.agent, &guest.session))
                != bound
                    .as_ref()
                    .map(|(project, agent, session)| (project, agent, session))
            {
                return Err(SeError::invalid(
                    "guest renewal",
                    "the original registered project",
                ));
            }
            call.authority = Some(crate::PresentedAuthority::Lease(se_types::Secret::new(
                guest.secret.expose().to_vec(),
            )?));
            frame = wire::encode_call_for_peer(self.hello.capabilities.as_deref(), &mut call)?;
        }
        let mut stream = self.stream.take().ok_or_else(|| {
            SeError::invalid(
                "IPC channel",
                "rediscovery after an incomplete exchange, keeping the original operation key",
            )
        })?;
        let writing = deadline.stage(WRITE_TIMEOUT)?;
        stream.set_bound(writing.native_bound());
        self.last_activity = Instant::now();
        *progress = ExchangeProgress::SendAttempted;
        wire::write_frame_bounded(&mut stream, &frame, &writing)?;
        stream.set_bound(deadline.native_bound());
        let limit = self.hello.maximum_reply_bytes.get() as usize;
        let bytes = wire::read_payload_bounded(&mut stream, limit, &deadline)?;
        Ok((stream, bytes, limit))
    }
}

/// A forget call, the one operation that gets the longer erasure bound.
pub fn is_erasure(request: &crate::IpcRequest) -> bool {
    matches!(request, crate::IpcRequest::Operation(op)
        if op.name == se_core::ops::StoreForget::META.name)
}
