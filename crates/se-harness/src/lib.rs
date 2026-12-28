//! Provider harness adapters, ACP transport, child process I/O, and shared harness contracts.
#[cfg(feature = "listener")]
pub mod acp;
#[cfg(feature = "listener")]
mod acp_terminal;
pub mod acquisition;
#[cfg(feature = "listener")]
pub mod child_io;
#[cfg(feature = "listener")]
mod codex_endpoint;
pub mod deadline;
#[cfg(feature = "listener")]
mod driver_session;
#[cfg(feature = "listener")]
pub mod grapt_image;
pub mod harness;
pub mod json_wire;
#[cfg(feature = "grapt")]
pub mod linked;
pub mod model;
pub mod network_env;
pub mod observation;
#[cfg(feature = "listener")]
pub mod pi_rpc;
#[cfg(feature = "runtime")]
pub mod pool;
pub mod ports;
#[cfg(feature = "listener")]
pub mod process_io;
pub mod provider_image;
pub mod session;
pub mod sign_in;
#[cfg(feature = "listener")]
pub mod startup_timing;
#[cfg(feature = "listener")]
mod stdio_transport;
#[cfg(test)]
#[path = "../../test-support/directory.rs"]
mod test_directory;
#[cfg(feature = "listener")]
pub mod tool_capture;
pub mod version;

pub use deadline::{
    CALL_TIMEOUT, CLIENT_PEER_PROOF_TIMEOUT, ClientOptions, Deadline, HELLO_TIMEOUT, IDLE_TIMEOUT,
    LIFECYCLE_TIMEOUT, LONG_POLL_TIMEOUT, PEER_PROOF_TIMEOUT, WRITE_TIMEOUT,
};
pub use harness::*;
pub use model::*;
pub use observation::{
    AgentObservation, AgentObservationPlan, observe_agent, prepare_agent_observation,
};
#[cfg(feature = "runtime")]
pub use pool::{BlockingClass, BlockingPool};
pub use ports::{AtlasHookConfigFn, BellRegistry, LivePublisher, LiveTurnRole};
#[cfg(all(unix, feature = "listener"))]
pub use process_io::UnixProviderIo;
#[cfg(all(windows, feature = "listener"))]
pub use process_io::WindowsProviderIo;
#[cfg(feature = "listener")]
pub use se_local_socket::{
    PeerProcess as LocalSocketPeer,
    identity::{DirectoryPin as SocketDirectory, ObjectId as LocalSocketId},
    probe_peer_identity as probe_local_socket_peer,
};
pub use session::*;
pub use sign_in::SignIn;
