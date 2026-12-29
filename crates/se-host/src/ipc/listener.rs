//! Evented transport on the supplied runtime. Native proof work shares the
//! caller's bounded blocking admission; this module creates no runtime/thread.
use super::*;
#[path = "listener/channel.rs"]
mod channel;
use crate::client::{
    auth, endpoint as codec,
    lease::{Deadline, HELLO_TIMEOUT, PEER_PROOF_TIMEOUT, WRITE_TIMEOUT, native_error},
    wire,
};
use channel::{bounded, receive, send};
#[path = "listener/connection.rs"]
mod connection;
#[path = "listener/refusal.rs"]
mod refusal;
#[path = "listener/retirement.rs"]
mod retirement;
use refusal::{send_prechallenge_refusal, send_refusal};
#[cfg(windows)]
#[path = "listener/startup.rs"]
mod startup;
pub use connection::IpcConnection;
pub(crate) use connection::StreamWriteOutcome;
pub use retirement::IpcClose;
use se_types::{Result, SeError};
use std::sync::{Arc, atomic::AtomicBool};
use tokio::{runtime::Handle, sync::Semaphore};
#[cfg(unix)]
type NativeEndpoint = se_proc::native_ipc::NativeUnixEndpoint;
#[cfg(windows)]
type NativeEndpoint = se_proc::native_ipc::NativePipeReservation;
#[cfg(unix)]
type NativeListener = tokio::net::UnixListener;
#[cfg(windows)]
type NativeListener = tokio::net::windows::named_pipe::NamedPipeServer;
#[cfg(unix)]
type NativeStream = tokio::net::UnixStream;
#[cfg(windows)]
type NativeStream = tokio::net::windows::named_pipe::NamedPipeServer;

pub struct IpcListener {
    native: NativeEndpoint,
    listener: NativeListener,
    record: EndpointRecord,
    runtime: Handle,
    blocking: Arc<Semaphore>,
    connections: Arc<Semaphore>,
    preauth: Arc<Semaphore>,
    incoming: Arc<Semaphore>,
    #[cfg(windows)]
    startup_clients: std::collections::VecDeque<startup::StartupClient>,
    #[cfg(windows)]
    startup_refusals: tokio::task::JoinSet<()>,
}
#[cfg(windows)]
fn evented_pipe(native: &NativeEndpoint) -> Result<NativeListener> {
    let pipe = tokio::net::windows::named_pipe::ServerOptions::new()
        .reject_remote_clients(true)
        .in_buffer_size(65536)
        .out_buffer_size(65536)
        .create(native.name())
        .map_err(|e| wire::io_failure("create protected evented pipe", e))?;
    use std::os::windows::io::AsHandle;
    native
        .verify_reactor_instance(pipe.as_handle())
        .map_err(native_error)?;
    Ok(pipe)
}
impl IpcListener {
    /// Call through bounded native preparation, before publishing endpoint.json.
    /// Windows keeps an occupied, protected first instance while the supplied
    /// Tokio reactor owns all application instances; no host handle cast occurs.
    pub fn bind(record: EndpointRecord, runtime: Handle, blocking: Arc<Semaphore>) -> Result<Self> {
        Self::bind_capacity(record, runtime, blocking, 32, 8)
    }
    /// Separate unauthenticated and authenticated capacities, supplied by the
    /// host configuration. A half-open channel never consumes an active slot.
    pub fn bind_with_limits(
        record: EndpointRecord,
        runtime: Handle,
        blocking: Arc<Semaphore>,
        limits: &crate::HostLimits,
    ) -> Result<Self> {
        Self::bind_capacity(
            record,
            runtime,
            blocking,
            limits.active_connections.get() as usize,
            limits.preauth_connections.get() as usize,
        )
    }
    fn bind_capacity(
        record: EndpointRecord,
        runtime: Handle,
        blocking: Arc<Semaphore>,
        active: usize,
        preauth: usize,
    ) -> Result<Self> {
        if active == 0 || active > 256 || preauth == 0 || preauth > active || preauth > 64 {
            return Err(SeError::invalid(
                "IPC capacities",
                "1..=256 active connections and 1..=min(active,64) pre-authentication connections",
            ));
        }
        codec::encode_endpoint(&record)?;
        if record.api != se_types::API_VERSION {
            return Err(SeError::invalid(
                "endpoint API",
                "this host's exact operation API",
            ));
        }
        se_proc::native_ipc::observe_ipc_self()
            .map_err(native_error)?
            .verify_instance(&record.epoch.owner, record.image_sha256)
            .map_err(native_error)?;
        let _entered = runtime.enter();
        #[cfg(unix)]
        let (native, listener) = match &record.address {
            IpcEndpoint::UnixSocket(path) => {
                let native = NativeEndpoint::bind(&path.to_local()?).map_err(native_error)?;
                let listener =
                    NativeListener::from_std(native.reactor_listener().map_err(native_error)?)
                        .map_err(|e| wire::io_failure("register native IPC listener", e))?;
                (native, listener)
            }
            _ => return Err(SeError::invalid("IPC endpoint", "a native Unix socket")),
        };
        #[cfg(windows)]
        let (native, listener) = match &record.address {
            IpcEndpoint::WindowsPipe(name) => {
                let native =
                    NativeEndpoint::create(std::ffi::OsStr::new(name)).map_err(native_error)?;
                let listener = evented_pipe(&native)?;
                (native, listener)
            }
            _ => return Err(SeError::invalid("IPC endpoint", "a local Windows pipe")),
        };
        drop(_entered);
        Ok(Self {
            native,
            listener,
            record,
            runtime,
            blocking,
            connections: Arc::new(Semaphore::new(active)),
            preauth: Arc::new(Semaphore::new(preauth)),
            // One additional incoming channel can deliver a typed capacity
            // refusal while every pre-authentication slot is occupied.
            incoming: Arc::new(Semaphore::new(preauth + 1)),
            #[cfg(windows)]
            startup_clients: std::collections::VecDeque::new(),
            #[cfg(windows)]
            startup_refusals: tokio::task::JoinSet::new(),
        })
    }
    async fn incoming_slot(&self) -> Result<tokio::sync::OwnedSemaphorePermit> {
        Arc::clone(&self.incoming)
            .acquire_owned()
            .await
            .map_err(|_| capacity_error("IPC incoming admission is closed"))
    }
    /// The caller can cancel idle accept by dropping its future. No peer JSON
    /// or credential is read until bounded native peer proof has succeeded.
    pub async fn accept(&mut self, cancelled: Arc<AtomicBool>) -> Result<AcceptedIpcStream> {
        // Bound tasks before OS accept. Once a channel is accepted no JSON,
        // proof or refusal write holds up the next accept. Dropping this future
        // cancels the admission wait just as it cancels an idle OS accept.
        #[cfg(unix)]
        let incoming_slot = self.incoming_slot().await?;
        #[cfg(unix)]
        let stream = self
            .listener
            .accept()
            .await
            .map_err(|e| wire::io_failure("accept IPC", e))?
            .0;
        #[cfg(windows)]
        let (stream, incoming_slot) = {
            self.reap_startup_refusals()?;
            match self.startup_clients.pop_front() {
                Some(startup::StartupClient {
                    stream,
                    incoming_slot,
                }) => (stream, incoming_slot),
                None => {
                    let slot = self.incoming_slot().await?;
                    (self.accept_pipe().await?, slot)
                }
            }
        };
        let proof_deadline = Deadline::from_options(&crate::client::ClientOptions {
            expected_generation: None,
            timeout: PEER_PROOF_TIMEOUT,
            cancelled: Arc::clone(&cancelled),
        })?;
        let preauth_slot = match Arc::clone(&self.preauth).try_acquire_owned() {
            Ok(slot) => Some(slot),
            Err(tokio::sync::TryAcquireError::NoPermits) => None,
            Err(tokio::sync::TryAcquireError::Closed) => {
                return Err(capacity_error("IPC pre-authentication admission is closed"));
            }
        };
        Ok(AcceptedIpcStream {
            stream: Arc::new(stream),
            record: self.record.clone(),
            runtime: self.runtime.clone(),
            blocking: Arc::clone(&self.blocking),
            preauth_slot,
            incoming_slot,
            connections: Arc::clone(&self.connections),
            proof_deadline,
            cancelled,
        })
    }
}
/// OS accept is complete. Drive this handshake in a per-connection task;
/// a silent peer occupies only its own bounded slot and absolute hello clock.
pub struct AcceptedIpcStream {
    stream: Arc<NativeStream>,
    record: EndpointRecord,
    runtime: Handle,
    blocking: Arc<Semaphore>,
    preauth_slot: Option<tokio::sync::OwnedSemaphorePermit>,
    incoming_slot: tokio::sync::OwnedSemaphorePermit,
    connections: Arc<Semaphore>,
    proof_deadline: Deadline,
    cancelled: Arc<AtomicBool>,
}
impl AcceptedIpcStream {
    pub async fn handshake(self) -> Result<PendingIpcHandshake> {
        let deadline = self.proof_deadline;
        let incoming_slot = self.incoming_slot;
        let stream = self.stream;
        let Some(preauth_slot) = self.preauth_slot else {
            let error = capacity_error("IPC pre-authentication capacity is occupied")
                .with_committed(se_types::ErrorCommitted::No);
            refusal::hello_error(&stream, &error, &deadline).await;
            return Err(error);
        };
        let permit = match bounded(&deadline, self.blocking.clone().acquire_owned()).await {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) => {
                let error =
                    SeError::invalid("IPC native admission", "an open bounded blocking pool");
                send_prechallenge_refusal(&stream, &error, &deadline).await;
                return Err(error);
            }
            Err(error) => {
                send_prechallenge_refusal(&stream, &error, &deadline).await;
                return Err(error);
            }
        };
        let observed = Arc::clone(&stream);
        let native_bound = deadline.native_bound();
        let proof = match bounded(
            &deadline,
            self.runtime.spawn_blocking(move || {
                let _permit = permit;
                #[cfg(unix)]
                let channel = {
                    use std::os::fd::AsFd;
                    observed.as_fd()
                };
                #[cfg(windows)]
                let channel = {
                    use std::os::windows::io::AsHandle;
                    observed.as_handle()
                };
                NativeIpcPlatform.peer_bounded(channel, &native_bound)
            }),
        )
        .await
        {
            Ok(Ok(Ok(proof))) => proof,
            Ok(Ok(Err(error))) => {
                send_prechallenge_refusal(&stream, &error, &deadline).await;
                return Err(error);
            }
            Ok(Err(_)) => {
                let error = SeError::invalid(
                    "IPC native observation",
                    "a successfully joined native peer check",
                );
                send_prechallenge_refusal(&stream, &error, &deadline).await;
                return Err(error);
            }
            Err(error) => {
                send_prechallenge_refusal(&stream, &error, &deadline).await;
                return Err(error);
            }
        };
        let challenge = match auth::OwnerChallenge::begin(&self.record, auth::ProofDomain::Owner) {
            Ok(challenge) => challenge,
            Err(error) => {
                send_prechallenge_refusal(&stream, &error, &deadline).await;
                return Err(error);
            }
        };
        let (input, deadline) =
            receive_hello(&stream, &challenge, deadline, self.cancelled).await?;
        let mut challenge = challenge;
        if matches!(input, HandshakeInput::Stop(_)) {
            challenge.stop_domain();
        }
        Ok(PendingIpcHandshake {
            stream,
            proof,
            challenge,
            input,
            record: self.record.clone(),
            deadline,
            preauth_slot,
            incoming_slot,
            connections: self.connections,
        })
    }
}
async fn receive_hello(
    stream: &NativeStream,
    challenge: &auth::OwnerChallenge,
    deadline: Deadline,
    cancelled: Arc<AtomicBool>,
) -> Result<(HandshakeInput, Deadline)> {
    let frame = match challenge.challenge().and_then(auth::encode_challenge) {
        Ok(frame) => frame,
        Err(error) => {
            send_prechallenge_refusal(stream, &error, &deadline).await;
            return Err(error);
        }
    };
    send(stream, &frame, &deadline).await?;
    let deadline = Deadline::from_options(&crate::client::ClientOptions {
        expected_generation: None,
        timeout: HELLO_TIMEOUT,
        cancelled,
    })?;
    let input = match receive(stream, &deadline, wire::MAX_ENDPOINT_BYTES)
        .await
        .and_then(|bytes| crate::client::hello::decode(bytes.as_bytes()))
    {
        Ok(input) => input,
        Err(error) => {
            let error = error.with_committed(se_types::ErrorCommitted::No);
            // An incomplete transport has no reliable reply channel.
            if error.code() != se_types::Code::IpcUnavailable {
                refusal::hello_error(stream, &error, &deadline).await;
            }
            return Err(error);
        }
    };
    Ok((input, deadline))
}

pub use crate::client::hello::DecodedHandshake as HandshakeInput;
/// Runtime admission owns this value until it has checked current credentials,
/// ancestry/provenance, revocation and generation. MAC validity alone is not Owner.
pub struct PendingIpcHandshake {
    stream: Arc<NativeStream>,
    proof: PeerProof,
    challenge: auth::OwnerChallenge,
    input: HandshakeInput,
    record: EndpointRecord,
    deadline: Deadline,
    preauth_slot: tokio::sync::OwnedSemaphorePermit,
    incoming_slot: tokio::sync::OwnedSemaphorePermit,
    connections: Arc<Semaphore>,
}
impl PendingIpcHandshake {
    pub fn peer(&self) -> &PeerProof {
        &self.proof
    }
    pub fn input(&self) -> &HandshakeInput {
        &self.input
    }
    pub fn verify_owner_mac(&mut self, key: &se_types::Secret) -> Result<()> {
        if let HandshakeInput::Stop(request) = &self.input
            && (request.expected_epoch != self.record.epoch
                || request.generation != self.record.generation)
        {
            return Err(SeError::invalid(
                "stop target",
                "the exact current epoch and generation",
            ));
        }
        let (nonce, mac) = match &self.input {
            HandshakeInput::Call(ClientHello {
                authority: PresentedAuthority::OwnerProof { nonce, mac },
                ..
            }) => (nonce, mac),
            HandshakeInput::Stop(request) => (&request.nonce, &request.mac),
            _ => {
                return Err(SeError::invalid(
                    "owner proof",
                    "a machine proof, with no fallback from a session credential",
                ));
            }
        };
        self.challenge
            .verify(key, nonce, &self.proof.native().binding(), mac)
    }
    /// A refusal requires no authority grant and transmits its typed reason
    /// without echoing raw credential/JSON bytes into diagnostics.
    pub async fn refuse(self, error: se_types::ErrorEnvelope) -> Result<()> {
        let frame = match self.input {
            HandshakeInput::Call(_) | HandshakeInput::Rebind(_) => {
                auth::encode_hello_refusal(&error)?
            }
            HandshakeInput::Stop(request) => codec::encode_stop_reply(
                &codec::RuntimeStopReply {
                    epoch: request.expected_epoch,
                    generation: request.generation,
                    key: request.key,
                    outcome: codec::RuntimeStopOutcome::Refused { error },
                },
                wire::DEFAULT_REPLY_BYTES as usize,
            )?,
        };
        send_refusal(&self.stream, &frame, &self.deadline).await
    }
    /// The claimed runtime is only a routing precondition; the peer is native.
    pub(crate) fn validate_rebind(&self) -> Result<()> {
        let HandshakeInput::Rebind(request) = &self.input else {
            return Err(SeError::invalid("rebind", "a native restart request"));
        };
        if request.expected_epoch != self.record.epoch
            || request.generation != self.record.generation
        {
            return Err(SeError::invalid(
                "rebind",
                "the currently verified runtime epoch and generation",
            ));
        }
        Ok(())
    }

    /// Reobserve the same native connection after a potentially delayed commit.
    pub(crate) fn recheck_rebind_peer(&self, deadline: &Deadline) -> Result<()> {
        #[cfg(unix)]
        let channel = {
            use std::os::fd::AsFd;
            self.stream.as_fd()
        };
        #[cfg(windows)]
        let channel = {
            use std::os::windows::io::AsHandle;
            self.stream.as_handle()
        };
        let observed = NativeIpcPlatform.peer_bounded(channel, &deadline.native_bound())?;
        if observed.native().binding() != self.proof.native().binding() {
            return Err(SeError::invalid(
                "rebind peer",
                "the same live process that requested the restart grant",
            ));
        }
        Ok(())
    }

    pub(crate) async fn finish_rebind(
        self,
        reply: &crate::client::rebind::RebindReply,
        deadline: &Deadline,
    ) -> Result<()> {
        self.validate_rebind()?;
        send(
            &self.stream,
            &crate::client::rebind::encode_reply(reply)?,
            &deadline.stage(WRITE_TIMEOUT)?,
        )
        .await
    }

    /// The unforgeable crate-local admission value comes from the runtime's
    /// current core authorization. No external caller can manufacture it.
    pub async fn finish(
        self,
        admitted: AuthorizedConnection,
        server_cap: std::num::NonZeroU32,
    ) -> Result<IpcConnection> {
        self.finish_with_guest(admitted, server_cap, None, None, false)
            .await
    }

    pub(crate) async fn finish_with_guest(
        self,
        _admitted: AuthorizedConnection,
        server_cap: std::num::NonZeroU32,
        guest: Option<crate::ConnectionTicket>,
        store_id: Option<&str>,
        prior_write: bool,
    ) -> Result<IpcConnection> {
        let HandshakeInput::Call(hello) = self.input else {
            return Err(SeError::invalid("IPC handshake", "an operation hello"));
        };
        let prior_write = prior_write
            || guest.is_some()
            || matches!(hello.authority, crate::PresentedAuthority::ExternalClaim(_));
        let negotiated = (|| {
            let slot = self
                .connections
                .try_acquire_owned()
                .map_err(|_| capacity_error("IPC authenticated connection capacity is occupied"))?;
            let mut ready =
                auth::negotiate_hello_with_store(&hello, &self.record, server_cap, store_id)?;
            ready.lease = guest;
            let frame = auth::encode_server_hello(&ready)?;
            Ok((slot, ready, frame))
        })();
        let (connection_slot, ready, frame) = match negotiated {
            Ok(ready) => ready,
            Err(error) => {
                let error = if prior_write {
                    crate::guard_prior_write(true, error)
                } else {
                    error.with_committed(se_types::ErrorCommitted::No)
                };
                refusal::hello_error(&self.stream, &error, &self.deadline).await;
                return Err(error);
            }
        };
        send(&self.stream, &frame, &self.deadline).await?;
        drop((self.preauth_slot, self.incoming_slot));
        Ok(IpcConnection {
            stream: Some(self.stream),
            peer: self.proof,
            hello: ready,
            authority: hello.authority,
            client_capabilities: hello.client_capabilities,
            awaiting: None,
            _connection_slot: connection_slot,
        })
    }
    pub async fn finish_stop(
        self,
        _admitted: AuthorizedConnection,
        reply: &codec::RuntimeStopReply,
        deadline: &Deadline,
    ) -> Result<()> {
        let HandshakeInput::Stop(request) = self.input else {
            return Err(SeError::invalid("IPC stop", "fixed stop control"));
        };
        if reply.epoch != request.expected_epoch
            || reply.generation != request.generation
            || reply.key != request.key
        {
            return Err(SeError::invalid(
                "IPC stop reply",
                "the original key and exact epoch/generation",
            ));
        }
        send(
            &self.stream,
            &codec::encode_stop_reply(reply, wire::DEFAULT_REPLY_BYTES as usize)?,
            &deadline.stage(WRITE_TIMEOUT)?,
        )
        .await
    }
}

fn capacity_error(reason: &str) -> SeError {
    SeError::new(se_types::Detail::StoreBusy(se_types::details::StoreBusy {
        waited_ms: 0,
        replay: None,
        reason: reason.into(),
        next_step: "Close an existing connection or wait for a bounded handshake to expire, then retry the original request key.".into(),
    }))
}

#[cfg(test)]
#[path = "listener/capacity_tests.rs"]
mod capacity_tests;
