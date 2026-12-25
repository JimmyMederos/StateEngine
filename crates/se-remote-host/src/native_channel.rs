//! A forwarded WebSocket bound to application authorization on the SSH pipe.
use super::{
    transport_io::{BudgetIo, Controls, FramedIo},
    wire::{Phase, ServerFrame},
    *,
};
use futures_util::StreamExt;
use se_types::{ApiVersion, Result, SeError};
use std::{sync::Arc, time::Duration};
use tokio::{net::TcpStream, time::timeout};
use tokio_tungstenite::tungstenite::{Message, protocol::WebSocketConfig};

use se_remote::channel::{Socket, unavailable};
pub(super) async fn open(
    route: &RemoteRoute,
    device: &MachineSession,
    signer: Arc<dyn CredentialSource>,
    blocking: &dyn BlockingRunner,
    forwards: &ssh::Forwards,
) -> Result<Socket> {
    route.validate()?;
    device.scope.validate()?;
    if route.host != device.host {
        return Err(auth::refused("route and saved machine identities disagree"));
    }
    let mut controls = Arc::new(Controls::default());
    let mut socket = match transport(route, CLIENT_DATA_PATH, controls.clone()).await {
        Ok(socket) => socket,
        Err(error)
            if error.code() == se_types::Code::ListenerUnavailable && route.forward.is_some() =>
        {
            let config = route
                .forward
                .clone()
                .ok_or_else(|| unavailable("saved SSH binding absent"))?;
            if let Some(refusal) = forwards.forwarding_refusal(&config).await {
                return Err(refusal.with_cause(error));
            }
            forwards
                .restart(config.clone(), signer.clone(), blocking)
                .await
                .map_err(|restart| restart.with_cause(error))?;
            controls = Arc::new(Controls::default());
            match transport(route, CLIENT_DATA_PATH, controls.clone()).await {
                Ok(socket) => socket,
                Err(error) => {
                    return Err(match forwards.forwarding_refusal(&config).await {
                        Some(refusal) => refusal.with_cause(error),
                        None => error,
                    });
                }
            }
        }
        Err(error) => return Err(error),
    };
    authorize_forwarded(&mut socket, route, device, signer, blocking, forwards).await?;
    controls.authenticated();
    Ok(socket)
}
async fn authorize_forwarded(
    socket: &mut Socket,
    route: &RemoteRoute,
    device: &MachineSession,
    signer: Arc<dyn CredentialSource>,
    blocking: &dyn BlockingRunner,
    forwards: &ssh::Forwards,
) -> Result<()> {
    timeout(Duration::from_secs(10), async {
        let channel = match receive(socket, Phase::PreAuth).await? {
            ServerFrame::Open { channel } => channel,
            ServerFrame::Error { error, .. } => return Err(error.with_far_origin().into()),
            _ => return Err(auth::refused("native forwarded channel identity is absent")),
        };
        let credential = crate::run_owned(blocking, Duration::from_secs(10), move || {
            signer.credential()
        })
        .await?;
        let config = route.forward.clone().ok_or_else(|| {
            auth::refused("application authorization requires the owned SSH connection")
        })?;
        let authorized = forwards
            .authorize(
                config,
                ssh::Authorization {
                    channel,
                    hello: RemoteHello {
                        protocol: ApiVersion {
                            major: CLIENT_PROTOCOL_MAJOR,
                            minor: CLIENT_PROTOCOL_MINOR,
                        },
                        host: device.host,
                        grant: device.grant.clone(),
                        device: device.device.clone(),
                        authority_revision: device.authority_revision,
                    },
                    credential,
                },
            )
            .await?;
        if authorized.host != device.host
            || authorized.grant != device.grant
            || authorized.authority_revision != device.authority_revision
            || authorized.protocol
                != (ApiVersion {
                    major: CLIENT_PROTOCOL_MAJOR,
                    minor: CLIENT_PROTOCOL_MINOR,
                })
        {
            return Err(auth::refused(
                "SSH authorization changed the saved environment or session",
            ));
        }
        match receive(socket, Phase::PreAuth).await? {
            ServerFrame::Ready(mut ready) => {
                // A concurrent native renewal can extend the same session
                // between the SSH authorization and its socket publication.
                if ready.expires_at < authorized.expires_at {
                    return Err(auth::refused("forwarded session lease moved backwards"));
                }
                ready.expires_at = authorized.expires_at;
                if ready != authorized {
                    return Err(auth::refused(
                        "forwarded listener disagrees with native SSH authorization",
                    ));
                }
            }
            ServerFrame::Error { error, .. } => return Err(error.with_far_origin().into()),
            _ => {
                return Err(auth::refused(
                    "forwarded listener disagrees with native SSH authorization",
                ));
            }
        }
        Ok::<_, SeError>(())
    })
    .await
    .map_err(|_| unavailable("SSH channel authorization deadline exceeded (10seconds)"))??;
    Ok(())
}
pub(super) async fn receive(socket: &mut Socket, phase: Phase) -> Result<ServerFrame> {
    loop {
        match socket.next().await {
            Some(Ok(Message::Text(text))) => return wire::decode(text.as_bytes(), phase),
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => (),
            Some(Ok(Message::Close(_))) | None => {
                return Err(unavailable("remote connection closed"));
            }
            Some(Err(tokio_tungstenite::tungstenite::Error::Io(_))) => {
                return Err(unavailable("remote transport interrupted"));
            }
            _ => {
                return Err(auth::refused(
                    "remote peer refused the closed JSON protocol; correct its version before retrying",
                ));
            }
        }
    }
}
pub(super) async fn transport(
    route: &RemoteRoute,
    path: &str,
    controls: Arc<Controls>,
) -> Result<Socket> {
    route.validate()?;
    // One deadline covers TCP and HTTP, rather than stacking timeout ladders.
    let socket = timeout(Duration::from_secs(10), async {
        let tcp = TcpStream::connect(route.address).await.map_err(|_| unavailable("the configured loopback forward is unreachable"))?;
        tcp.set_nodelay(true).map_err(|_| unavailable("TCP latency configuration failed"))?;
        let io = BudgetIo::new(tcp, controls.clone());
        let io = FramedIo::new(io);
        let ws_config = WebSocketConfig::default().read_buffer_size(8192).write_buffer_size(0)
            .max_write_buffer_size(REMOTE_FRAME_BYTES + 1024)
            .max_frame_size(Some(REMOTE_FRAME_BYTES)).max_message_size(Some(REMOTE_FRAME_BYTES));
        // Fixed Host/SNI localhost, no Origin/cookies/credential header, and no redirect.
        // TCP goes only to the already validated address; no URI DNS lookup occurs.
        let uri = format!("ws://localhost{path}");
        let (socket, reply) = tokio_tungstenite::client_async_with_config(uri, io, Some(ws_config)).await
            .map_err(|error| match error {
                tokio_tungstenite::tungstenite::Error::Io(_)
                | tokio_tungstenite::tungstenite::Error::ConnectionClosed
                | tokio_tungstenite::tungstenite::Error::AlreadyClosed
                | tokio_tungstenite::tungstenite::Error::Protocol(tokio_tungstenite::tungstenite::error::ProtocolError::HandshakeIncomplete) => unavailable("native client WebSocket Upgrade interrupted"),
                _ => auth::refused("native client WebSocket Upgrade or protocol refused; correct the explicit route before retrying"),
            })?;
        Ok::<_, SeError>(se_remote::channel::upgraded(socket, &reply))
    }).await.map_err(|_| unavailable("TCP/HTTP header deadline exceeded (10seconds)"))??;
    Ok(socket)
}
