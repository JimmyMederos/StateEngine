use crate::ClaudeHookInput;
use se_types::{ApiVersion, Generation, HostEpoch, IdempotencyKey, NativePath, Secret};
use std::num::NonZeroU32;
#[cfg(unix)]
pub type BorrowedChannel<'a> = std::os::fd::BorrowedFd<'a>;
#[cfg(windows)]
pub type BorrowedChannel<'a> = std::os::windows::io::BorrowedHandle<'a>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpcEndpoint {
    UnixSocket(NativePath),
    WindowsPipe(String),
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointRecord {
    pub schema: u16,
    pub address: IpcEndpoint,
    pub epoch: HostEpoch,
    pub generation: Generation,
    pub kind: crate::HostKind,
    pub listener_port: Option<u16>,
    pub api: ApiVersion,
    pub package_version: String,
    pub image_sha256: se_types::Sha256,
}
pub struct PeerProof {
    pub(crate) native: se_proc::native_ipc::NativeIpcPeer,
}
impl PeerProof {
    pub fn native(&self) -> &se_proc::native_ipc::NativeIpcPeer {
        &self.native
    }
}
pub struct NativeIpcPlatform;
impl NativeIpcPlatform {
    pub fn peer_bounded(
        &self,
        channel: BorrowedChannel<'_>,
        bound: &se_proc::native_ipc::IpcIoBound,
    ) -> se_types::Result<PeerProof> {
        se_proc::native_ipc::observe_ipc_peer_bounded(
            channel,
            se_proc::native_ipc::IpcPeerSide::Client,
            bound,
        )
        .map(|native| PeerProof { native })
        .map_err(crate::client::lease::native_error)
    }
    pub fn verify_server_bounded(
        &self,
        channel: BorrowedChannel<'_>,
        endpoint: &EndpointRecord,
        bound: &se_proc::native_ipc::IpcIoBound,
    ) -> se_types::Result<PeerProof> {
        let native = se_proc::native_ipc::observe_ipc_peer_bounded(
            channel,
            se_proc::native_ipc::IpcPeerSide::Server,
            bound,
        )
        .map_err(crate::client::lease::native_error)?;
        native
            .verify_instance(&endpoint.epoch.owner, endpoint.image_sha256)
            .map_err(crate::client::lease::native_error)?;
        Ok(PeerProof { native })
    }
}
impl IpcPlatform for NativeIpcPlatform {
    fn peer(&self, channel: BorrowedChannel<'_>) -> se_types::Result<PeerProof> {
        se_proc::native_ipc::observe_ipc_peer(channel, se_proc::native_ipc::IpcPeerSide::Client)
            .map(|native| PeerProof { native })
            .map_err(crate::client::lease::native_error)
    }
    fn verify_server(
        &self,
        channel: BorrowedChannel<'_>,
        endpoint: &EndpointRecord,
    ) -> se_types::Result<PeerProof> {
        let native = se_proc::native_ipc::observe_ipc_peer(
            channel,
            se_proc::native_ipc::IpcPeerSide::Server,
        )
        .map_err(crate::client::lease::native_error)?;
        native
            .verify_instance(&endpoint.epoch.owner, endpoint.image_sha256)
            .map_err(crate::client::lease::native_error)?;
        Ok(PeerProof { native })
    }
}
#[derive(Clone, Debug)]
pub struct ServerChallenge {
    pub version: ApiVersion,
    pub epoch: HostEpoch,
    pub nonce: [u8; 32],
    pub image_sha256: se_types::Sha256,
}
/// Safe port to native credential acquisition. No caller-supplied uid/PID/SID
/// is proof; the implementation obtains it from this already-open channel.
pub trait IpcPlatform: Send + Sync {
    fn peer(&self, channel: BorrowedChannel<'_>) -> se_types::Result<PeerProof>;
    fn verify_server(
        &self,
        channel: BorrowedChannel<'_>,
        endpoint: &EndpointRecord,
    ) -> se_types::Result<PeerProof>;
}
pub const MAX_CAPABILITIES: usize = 32;
pub const MAX_CAPABILITY_LEN: usize = 64;
pub const CAPABILITY_IPC_CAPABILITIES: &str = "ipc.capabilities";
/// The host accepts `session.publish_turn`.
pub const CAPABILITY_SESSION_PUBLISH_TURN: &str = "session.publish_turn";
/// The host accepts the external `session_activity` request and gates `mail_wait` on it.
pub const CAPABILITY_SESSION_ACTIVITY: &str = "session.activity";
pub const HOST_CAPABILITIES: &[&str] = &[
    CAPABILITY_IPC_CAPABILITIES,
    crate::events::EVENTS_SUBSCRIBE_CAPABILITY,
    CAPABILITY_SESSION_PUBLISH_TURN,
    CAPABILITY_SESSION_ACTIVITY,
];

pub struct ClientHello {
    pub version: ApiVersion,
    pub expected_generation: Option<Generation>,
    pub maximum_reply_bytes: NonZeroU32,
    pub authority: PresentedAuthority,
    pub client_capabilities: Option<Vec<String>>,
}
pub enum PresentedAuthority {
    OwnerProof {
        nonce: [u8; 32],
        mac: Secret,
    },
    Session(Secret),
    Launch(Secret),
    /// Request an identity-free connection scoped to the native caller's cwd.
    GuestBootstrap(se_types::NativePath),
    /// Renew the original session after expiry using its native process custody.
    SessionBootstrap(Secret),
    /// A short-lived ticket issued for this native connection.
    Lease(Secret),
    /// Open a pending external seat claim bound to native peer/birth, nonce, and generation.
    ExternalClaim(Box<crate::external::ExternalClaimBootstrap>),
    /// An owner-approved external seat capability, strictly held in transport process memory.
    ExternalSession(Secret),
}
#[derive(Clone, Debug)]
pub struct ConnectionTicket {
    pub project: se_types::ProjectId,
    pub agent: Option<se_types::AgentId>,
    pub session: Option<se_types::SessionId>,
    pub secret: std::sync::Arc<Secret>,
    pub lifetime_ms: u64,
}
#[derive(Clone, Debug)]
pub struct ServerHello {
    pub version: ApiVersion,
    pub epoch: HostEpoch,
    pub generation: Generation,
    pub maximum_reply_bytes: NonZeroU32,
    pub lease: Option<ConnectionTicket>,
    pub package_version: Option<String>,
    pub store_id: Option<String>,
    pub capabilities: Option<Vec<String>>,
}
pub struct AuthorizedConnection {
    pub(crate) _private: (),
}
pub struct RawOperation {
    pub name: String,
    pub arguments: serde_json::Value,
    /// Raw ingress only: the registry decoder requires this for every public
    /// mutation before admission; None is legal only for reads or the closed
    /// natural-key capture/marker exception, never an admitted keyless write.
    pub key: Option<IdempotencyKey>,
}
pub struct OperationOutput {
    pub schema: String,
    pub value: serde_json::Value,
    pub window: Option<se_types::Window>,
}
pub enum IpcRequest {
    Adopt(crate::adoption::Input),
    #[cfg(feature = "remote")]
    RemoteOwner(Box<crate::remote::OwnerInput>),
    External(Box<crate::external::ExternalRequest>),
    Subscribe(Box<crate::events::SubscribeRequest>),
    Operation(RawOperation),
    Hook(ClaudeHookInput),
}
pub struct IpcEnvelope {
    pub version: ApiVersion,
    pub request_id: u64,
    pub generation: Generation,
    pub authority: Option<PresentedAuthority>,
    /// Native CLI console observation. Owner MAC plus a matching native peer
    /// check are required before it can establish human presence.
    pub presence: Option<crate::client::presence::OwnerPresence>,
    /// Raw CLI route metadata, decoded by the core's sole CliSelections DTO
    /// inside the admitted snapshot. Never merged into MCP operation inputs;
    /// hooks carry None and a supplied filter never widens authority.
    pub cli_selections: Option<serde_json::Value>,
    pub request: IpcRequest,
}
pub struct IpcResponse {
    pub version: ApiVersion,
    pub request_id: u64,
    pub generation: Generation,
    pub result: IpcResult,
}
pub enum IpcResult {
    Output(Box<OperationOutput>),
    Error(se_types::ErrorEnvelope),
}

#[cfg(feature = "listener")]
#[path = "ipc/listener.rs"]
mod listener;
#[cfg(feature = "listener")]
pub use listener::*;
