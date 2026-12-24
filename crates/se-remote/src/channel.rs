//! Authenticated socket boundary supplied by the native host.
use super::{
    CredentialSource, MachineSession, REMOTE_CAPABILITIES_HEADER, RemoteCapabilities, RemoteFuture,
    RemoteRoute,
    transport_io::{BudgetIo, FramedIo},
};
use se_types::{Detail, SeError, details};
use std::{sync::Arc, time::Duration};
use tokio::net::TcpStream;
use tokio_tungstenite::WebSocketStream;
pub type Socket = WebSocketStream<FramedIo<BudgetIo<TcpStream>>>;
/// Keep what the peer named in its Upgrade reply beside its socket.
pub fn upgraded(
    mut socket: Socket,
    reply: &tokio_tungstenite::tungstenite::handshake::client::Response,
) -> Socket {
    let named = reply.headers().get(REMOTE_CAPABILITIES_HEADER);
    let named = named.and_then(|value| value.to_str().ok());
    let peer = named.map(RemoteCapabilities::parse).unwrap_or_default();
    socket.get_mut().set_peer(peer);
    socket
}
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
pub fn unavailable(reason: &str) -> SeError {
    unavailable_with_next_step(
        reason,
        "Check the saved SSH destination and machine name. Keep the original request key when retrying a send.",
    )
}
/// Non-send operations (the initial bootstrap) carry their own next step;
/// the detail shape stays one listener-unavailable.
pub fn unavailable_with_next_step(reason: &str, next_step: &str) -> SeError {
    SeError::new(Detail::ListenerUnavailable(details::ListenerUnavailable {
        subject: "remote machine connection".into(),
        reason: reason.into(),
        next_step: next_step.into(),
    }))
}
/// Resource pressure refuses one operation without changing its authority.
pub fn busy(reason: &str) -> SeError {
    SeError::new(Detail::RemoteBusy(details::RemoteBusy {
        reason: reason.into(),
        next_step: "Let outstanding work finish or cancel a read/watch, then retry the request; retain the SSH binding and original send idempotency key.".into(),
    }))
}

/// Opens the saved route and completes native authorization before returning.
pub trait PeerIo: Send + Sync {
    fn open<'a>(
        &'a self,
        route: RemoteRoute,
        device: &'a MachineSession,
        signer: Arc<dyn CredentialSource>,
    ) -> RemoteFuture<'a, Socket>;
}
