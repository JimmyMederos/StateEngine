//! One transport connection. WebSocket framing runs over the agent's private
//! local socket (AF_UNIX on Windows too), or over stdio; never a TCP fallback.
use super::*;
#[cfg(any(unix, windows))]
use futures_util::{SinkExt, StreamExt};
#[cfg(any(unix, windows))]
use se_types::RecoveryPendingReason;
use std::num::NonZeroU32;
#[cfg(any(unix, windows))]
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message as WsMessage, protocol::WebSocketConfig},
};
#[cfg(any(unix, windows))]
type Socket = WebSocketStream<se_local_socket::Stream>;

pub(super) enum Sender {
    Closed,
    Stdio {
        io: Arc<dyn ProviderIoPlatform>,
        port: Arc<ProviderTransport>,
    },
    #[cfg(any(unix, windows))]
    Socket(futures_util::stream::SplitSink<Socket, WsMessage>),
}
pub(super) enum Receiver {
    Stdio {
        io: Arc<dyn ProviderIoPlatform>,
        port: Arc<ProviderTransport>,
        reader: transport::Reader,
    },
    #[cfg(any(unix, windows))]
    Socket(futures_util::stream::SplitStream<Socket>),
}
pub(super) async fn open(
    io: Arc<dyn ProviderIoPlatform>,
    port: Arc<ProviderTransport>,
    socket: Option<&Path>,
    cx: &CallContext,
) -> Result<(Sender, Receiver)> {
    #[cfg(any(unix, windows))]
    if let Some(path) = socket {
        let until = tokio::time::Instant::now() + cx.timeout;
        let stream = loop {
            match se_local_socket::connect(path).await {
                Ok(stream) => break stream,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                    ) =>
                {
                    if tokio::time::Instant::now() >= until {
                        return Err(se_core::scope::unreadable(
                            "Codex private listener readiness",
                            &error.to_string(),
                        )
                        .with_recovery_reason(RecoveryPendingReason::ProviderGone));
                    }
                    tokio::time::sleep_until(
                        (tokio::time::Instant::now() + Duration::from_millis(25)).min(until),
                    )
                    .await;
                }
                Err(error) => {
                    return Err(se_core::scope::unreadable(
                        "Codex private listener",
                        &error.to_string(),
                    ));
                }
            }
        };
        let config = WebSocketConfig::default()
            .read_buffer_size(16384)
            .write_buffer_size(8192)
            .max_write_buffer_size(wire::MAX_LINE_BYTES + 1024)
            .max_message_size(Some(wire::MAX_LINE_BYTES))
            .max_frame_size(Some(wire::MAX_LINE_BYTES));
        let (socket, _) = tokio::time::timeout_at(
            until,
            tokio_tungstenite::client_async_with_config("ws://localhost/", stream, Some(config)),
        )
        .await
        .map_err(|_| {
            incompatible(
                "private WebSocket handshake timed out",
                "Retry after repairing the owned listener.",
            )
            .with_recovery_reason(RecoveryPendingReason::ProviderSilent)
        })?
        .map_err(|e| {
            use tokio_tungstenite::tungstenite::Error;
            let error = se_core::scope::unreadable("Codex WebSocket Upgrade", &e.to_string());
            match e {
                Error::Http(_) => {
                    error.with_recovery_reason(RecoveryPendingReason::ProviderRefused)
                }
                Error::ConnectionClosed | Error::AlreadyClosed | Error::Io(_) => {
                    error.with_recovery_reason(RecoveryPendingReason::ProviderGone)
                }
                _ => error,
            }
        })?;
        let (write, read) = socket.split();
        return Ok((Sender::Socket(write), Receiver::Socket(read)));
    }
    #[cfg(not(any(unix, windows)))]
    let _ = (socket, cx);
    Ok((
        Sender::Stdio {
            io: io.clone(),
            port: port.clone(),
        },
        Receiver::Stdio {
            io,
            port,
            reader: Default::default(),
        },
    ))
}
impl Sender {
    pub(super) fn is_closed(&self) -> bool {
        matches!(self, Self::Closed)
    }
    pub(super) async fn send_approval(
        &mut self,
        bytes: Vec<u8>,
        cx: CallContext,
    ) -> std::result::Result<(), (SeError, bool)> {
        match self {
            Self::Closed => Err((
                SeError::invalid("Codex transport", "the retained open connection"),
                true,
            )),
            Self::Stdio { io, port } => {
                let expected = bytes.len();
                let written = match io.write(port, bytes, cx).await {
                    Ok(w) => w,
                    Err(e) => return Err((e, false)),
                };
                if written.completed_bytes == 0 && written.failure.is_none() {
                    return Err((
                        se_core::scope::unreadable(
                            "Codex approval response",
                            "no bytes were written; the approval remains open to retry",
                        ),
                        true,
                    ));
                }
                if written.failure.is_some() || written.completed_bytes as usize != expected {
                    return Err((
                        se_core::scope::unreadable(
                            "Codex approval response",
                            &format!(
                                "partial write ({} of {expected} bytes); acceptance is uncertain",
                                written.completed_bytes
                            ),
                        ),
                        false,
                    ));
                }
                Ok(())
            }
            #[cfg(any(unix, windows))]
            Self::Socket(_) => self.send(bytes, cx).await.map_err(|e| (e, false)),
        }
    }
    pub(super) async fn send(&mut self, bytes: Vec<u8>, cx: CallContext) -> Result<()> {
        match self {
            Self::Closed => Err(SeError::invalid(
                "Codex transport",
                "the retained open connection",
            )),
            Self::Stdio { io, port } => transport::write(io.as_ref(), port, bytes, cx).await,
            #[cfg(any(unix, windows))]
            Self::Socket(socket) => {
                let text = std::str::from_utf8(bytes.strip_suffix(b"\n").unwrap_or(&bytes))
                    .map_err(|_| SeError::invalid("Codex request", "a UTF-8 JSON frame"))?;
                tokio::time::timeout(cx.timeout, socket.send(WsMessage::text(text)))
                    .await
                    .map_err(|_| {
                        incompatible(
                            "RPC write deadline; acceptance is unknown",
                            "Retain the original input identity; do not resend blindly.",
                        )
                        .with_recovery_reason(RecoveryPendingReason::ProviderSilent)
                    })?
                    .map_err(|e| {
                        se_core::scope::unreadable(
                            "Codex RPC write; acceptance is unknown",
                            &e.to_string(),
                        )
                        .with_recovery_reason(RecoveryPendingReason::ProviderGone)
                    })
            }
        }
    }
    pub(super) async fn close(&mut self, cx: CallContext) -> Result<()> {
        match self {
            Self::Closed => Ok(()),
            Self::Stdio { io, port } => io.finish_input(port, cx).await,
            #[cfg(any(unix, windows))]
            Self::Socket(socket) => tokio::time::timeout(cx.timeout, socket.close())
                .await
                .map_err(|_| {
                    incompatible(
                        "WebSocket close timed out",
                        "Retain native custody and retry cleanup.",
                    )
                })?
                .map_err(|e| se_core::scope::unreadable("Codex WebSocket close", &e.to_string())),
        }
    }
}
impl Receiver {
    pub(super) async fn next(
        &mut self,
        cx: CallContext,
    ) -> Result<Option<(wire::Message, std::time::Instant)>> {
        match self {
            Self::Stdio { io, port, reader } => match reader.next(io.as_ref(), port, cx).await? {
                Some(message) => Ok(Some((message, reader.observed_at()?))),
                None => Ok(None),
            },
            #[cfg(any(unix, windows))]
            Self::Socket(socket) => loop {
                match tokio::time::timeout(cx.timeout, socket.next())
                    .await
                    .map_err(|_| {
                        incompatible(
                            "WebSocket read timed out",
                            "Inspect the retained provider connection.",
                        )
                    })? {
                    Some(Ok(WsMessage::Text(text))) => {
                        let observed_at = std::time::Instant::now();
                        return wire::decode(text.as_bytes())
                            .map(|message| Some((message, observed_at)));
                    }
                    Some(Ok(WsMessage::Close(_))) | None => return Ok(None),
                    Some(Ok(WsMessage::Ping(_) | WsMessage::Pong(_))) => continue,
                    Some(Ok(_)) => {
                        return Err(SeError::invalid("Codex WebSocket", "JSON text messages"));
                    }
                    Some(Err(error)) => {
                        return Err(se_core::scope::unreadable(
                            "Codex WebSocket read",
                            &error.to_string(),
                        ));
                    }
                }
            },
        }
    }
}
pub(super) async fn drain(
    io: Arc<dyn ProviderIoPlatform>,
    port: Arc<ProviderTransport>,
    stream: ProviderStream,
    generation: se_types::Generation,
) {
    let chunk = NonZeroU32::new(16384).unwrap_or(NonZeroU32::MIN);
    loop {
        match io
            .read(
                &port,
                stream,
                chunk,
                context(generation, Duration::from_secs(86400)),
            )
            .await
        {
            Ok(StreamRead::Bytes(_)) => (),
            _ => return,
        }
    }
}
