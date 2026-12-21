//! Loopback HTTP/1 listener and per-connection service (section 40 §7.3, H17).
//! One request per connection: keep-alive is off, so pipelined requests are
//! never parsed. Upgrades are never enabled. Responses carry no CORS headers.
use super::{
    admission::{self, MAX_BODY_BYTES, Refusal, Route},
    mcp::HttpBackend,
};
use crate::{
    HostedRouter, McpReply,
    client::{
        ClientOptions,
        lease::{CALL_TIMEOUT, Deadline},
    },
};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header,
};
use se_types::Result;
use std::{
    convert::Infallible,
    net::{IpAddr, Ipv4Addr},
    pin::pin,
    sync::{Arc, Mutex, atomic::AtomicBool},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, watch},
};

/// Active request connections; parked mail has its own negotiated session cap.
pub(crate) const ACTIVE_CONNECTIONS: usize = 64;
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// hyper's smallest legal read buffer is 8 KiB; 16 KiB bounds the header block.
const MAX_HEADER_BYTES: usize = 16 * 1024;
const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);
const CLOSE_TIMEOUT: Duration = Duration::from_millis(100);

pub struct HttpListener {
    listener: TcpListener,
    port: u16,
    slots: Arc<Semaphore>,
}
impl HttpListener {
    /// 127.0.0.1 only; never a wildcard or LAN address. `configured` is the
    /// stable `runtime.listen_port` init persisted: it is bound exactly, and a
    /// busy port refuses startup rather than moving silently. With no
    /// configured port, the OS picks one. Call inside the supplied runtime:
    /// registration needs its reactor.
    pub fn bind(configured: Option<u16>) -> Result<Self> {
        let io = |what: &str, error: std::io::Error| {
            se_core::scope::unreadable(what, &error.to_string()).with_cause(error)
        };
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, configured.unwrap_or(0)))
            .map_err(|e| match configured {
                Some(port) if e.kind() == std::io::ErrorKind::AddrInUse => {
                    se_types::SeError::new(se_types::Detail::ListenerUnavailable(
                        se_types::details::ListenerUnavailable {
                            subject: format!("configured loopback port {port} (runtime.listen_port)"),
                            reason: e.to_string(),
                            next_step: "Choose an unused port in 20000..29999 and set runtime.listen_port in the selected host configuration (config.toml for the CLI), then retry startup. Explicit ports are never changed automatically.".into(),
                        },
                    ))
                    .with_cause(e)
                }
                Some(port) => io(
                    &format!("configured loopback port {port} (runtime.listen_port)"),
                    e,
                ),
                None => io("loopback HTTP bind", e),
            })?;
        listener
            .set_nonblocking(true)
            .map_err(|e| io("loopback HTTP listener mode", e))?;
        let port = listener
            .local_addr()
            .map_err(|e| io("loopback HTTP address", e))?
            .port();
        let listener =
            TcpListener::from_std(listener).map_err(|e| io("loopback HTTP registration", e))?;
        Ok(Self {
            listener,
            port,
            slots: Arc::new(Semaphore::new(ACTIVE_CONNECTIONS)),
        })
    }
    pub fn port(&self) -> u16 {
        self.port
    }
    /// The next connection that fits the active cap. Over-cap peers are closed
    /// at once rather than queued; the caller retries like any refused connect.
    pub(crate) async fn accept(&self) -> Result<(TcpStream, OwnedSemaphorePermit)> {
        loop {
            let (stream, _) = self.listener.accept().await.map_err(|error| {
                se_core::scope::unreadable("loopback HTTP accept", &error.to_string())
                    .with_cause(error)
            })?;
            match Arc::clone(&self.slots).try_acquire_owned() {
                Ok(permit) => return Ok((stream, permit)),
                Err(_) => drop(stream),
            }
        }
    }
}

/// Serve one connection to completion, or close it gracefully once the host
/// fence publishes its shutdown deadline. A proven parked wait releases the
/// active permit only after acquiring its separate session slot.
pub(crate) async fn connection(
    router: HostedRouter,
    mut stream: TcpStream,
    port: u16,
    permit: OwnedSemaphorePermit,
    mut shutdown: watch::Receiver<Option<Deadline>>,
) -> Result<()> {
    let peer = stream
        .peer_addr()
        .map_err(|error| se_core::scope::unreadable("HTTP native peer", &error.to_string()))?
        .ip();
    let permit = Arc::new(Mutex::new(Some(permit)));
    let active = Arc::clone(&permit);
    let service = hyper::service::service_fn(move |request| {
        let router = router.clone();
        let active = Arc::clone(&active);
        async move { Ok::<_, Infallible>(respond(&router, request, port, peer, active).await) }
    });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .max_buf_size(MAX_HEADER_BYTES)
        .keep_alive(false);
    let result = {
        let mut served =
            pin!(builder.serve_connection(hyper_util::rt::TokioIo::new(&mut stream), service));
        let finished = if shutdown.borrow().is_some() {
            None
        } else {
            tokio::select! {
                biased;
                result = served.as_mut() => Some(result),
                _ = shutdown.changed() => None,
            }
        };
        match finished {
            Some(result) => result,
            None => {
                served.as_mut().graceful_shutdown();
                let limit = tokio::time::Instant::now() + GRACEFUL_SHUTDOWN_TIMEOUT;
                let limit = shutdown.borrow().as_ref().map_or(limit, |deadline| {
                    limit.min(tokio::time::Instant::from_std(deadline.at()))
                });
                let Ok(result) = tokio::time::timeout_at(limit, served).await else {
                    return Ok(());
                };
                result
            }
        }
    };
    if result.is_ok() {
        finish_close(&mut stream, &mut shutdown).await;
    }
    drop(permit);
    // A client that disconnects mid-request is an ordinary closed connection.
    result.or_else(|error| {
        if error.is_incomplete_message() || error.is_canceled() || error.is_timeout() {
            Ok(())
        } else {
            Err(se_core::scope::unreadable(
                "loopback HTTP connection",
                &error.to_string(),
            ))
        }
    })
}

/// An early response can leave request bytes in flight. Stage the close as in
/// RFC 9112 section 9.6 so a full close does not discard the response prematurely.
/// Discard bytes without parsing another request, within fixed time/byte bounds.
async fn finish_close(stream: &mut TcpStream, shutdown: &mut watch::Receiver<Option<Deadline>>) {
    if shutdown.borrow().is_some() {
        return;
    }
    let drain = async {
        stream.shutdown().await?;
        let mut remaining = MAX_BODY_BYTES + MAX_HEADER_BYTES;
        let mut buffer = [0_u8; 4096];
        while remaining > 0 {
            let limit = remaining.min(buffer.len());
            let read = stream.read(&mut buffer[..limit]).await?;
            if read == 0 {
                break;
            }
            remaining -= read;
        }
        Ok::<_, std::io::Error>(())
    };
    tokio::select! {
        biased;
        _ = shutdown.changed() => {}
        _ = tokio::time::timeout(CLOSE_TIMEOUT, drain) => {}
    }
}

async fn respond(
    router: &HostedRouter,
    request: Request<Incoming>,
    port: u16,
    peer: IpAddr,
    active: Arc<Mutex<Option<OwnedSemaphorePermit>>>,
) -> Response<Full<Bytes>> {
    let route = match admission::admit(&request, port) {
        Ok(route) => route,
        Err(refusal) => return refused(&refusal),
    };
    match route {
        Route::Livez => json(
            StatusCode::OK,
            &serde_json::json!({"ok": true, "api": se_types::API_VERSION}),
        ),
        Route::Mail => respond_mail(router, request, active).await,
        Route::Proof => respond_proof(router, request, port, peer).await,
        Route::Mcp => respond_mcp(router, request).await,
    }
}

/// Serve a mail page or hand a session header to the bell.
async fn respond_mail(
    router: &HostedRouter,
    request: Request<Incoming>,
    active: Arc<Mutex<Option<OwnedSemaphorePermit>>>,
) -> Response<Full<Bytes>> {
    if request.headers().contains_key("x-se-mail-session") {
        return super::mail::bell::respond(router, request, active).await;
    }
    let secret = match admission::bearer(request.headers()) {
        Ok(Some(secret)) => Arc::new(secret),
        _ => {
            return refused(&Refusal {
                status: StatusCode::UNAUTHORIZED,
                reason: "an active session bearer is required; relaunch the agent",
                allow: None,
            });
        }
    };
    let values = request.headers().get_all("last-event-id");
    let mut values = values.iter();
    let after = match values.next() {
        None => None,
        Some(value) => match value
            .to_str()
            .ok()
            .and_then(|text| se_types::Cursor::new(text).ok())
        {
            Some(cursor) => Some(cursor.as_str().to_owned()),
            None => return status_only(StatusCode::BAD_REQUEST),
        },
    };
    if values.next().is_some() {
        return status_only(StatusCode::BAD_REQUEST);
    }
    let deadline = match request_deadline() {
        Ok(deadline) => deadline,
        Err(_) => return status_only(StatusCode::SERVICE_UNAVAILABLE),
    };
    match router.next_mail(secret, after, active, &deadline).await {
        Ok(page) => match serde_json::to_value(page) {
            Ok(value) => json(StatusCode::OK, &value),
            Err(_) => status_only(StatusCode::INTERNAL_SERVER_ERROR),
        },
        Err(error) => json(
            StatusCode::CONFLICT,
            &serde_json::json!({"error": error.body}),
        ),
    }
}
/// Answer a local HTTP proof challenge.
async fn respond_proof(
    router: &HostedRouter,
    request: Request<Incoming>,
    port: u16,
    peer: IpAddr,
) -> Response<Full<Bytes>> {
    let deadline = match request_deadline() {
        Ok(deadline) => deadline,
        Err(_) => return status_only(StatusCode::SERVICE_UNAVAILABLE),
    };
    let body = Limited::new(request.into_body(), 1024).collect();
    let body = match tokio::time::timeout(deadline.remaining().unwrap_or_default(), body).await {
        Ok(Ok(body)) => body.to_bytes(),
        _ => return status_only(StatusCode::BAD_REQUEST),
    };
    let challenge = match serde_json::from_slice::<super::proof::Challenge>(&body) {
        Ok(challenge) => challenge,
        Err(_) => return status_only(StatusCode::BAD_REQUEST),
    };
    match router
        .local_http_proof(challenge, port, peer, &deadline)
        .await
    {
        Ok(value) => json(StatusCode::OK, &value),
        Err(_) => json(
            StatusCode::CONFLICT,
            &serde_json::json!({"error": "use a fresh challenge with the running host; obtain credentials only over protected IPC"}),
        ),
    }
}
/// Dispatch an MCP request to the hosted backend.
async fn respond_mcp(router: &HostedRouter, request: Request<Incoming>) -> Response<Full<Bytes>> {
    // Ordinary initialization stays anonymous. An explicitly supplied
    // first-use pair is verified even before the provider lists tools.
    let (secret, malformed) = match admission::bearer(request.headers()) {
        Ok(secret) => (secret, false),
        Err(_) => (None, true),
    };
    let (session_proof, malformed_proof) = match admission::session_proof(request.headers()) {
        Ok(value) => (value.map(Arc::new), false),
        Err(_) => (None, true),
    };
    let deadline = match request_deadline() {
        Ok(deadline) => deadline,
        Err(_) => return status_only(StatusCode::SERVICE_UNAVAILABLE),
    };
    // Count actual bytes whatever Content-Length claimed, within the
    // same request clock as execution.
    let body = Limited::new(request.into_body(), MAX_BODY_BYTES).collect();
    let body = match tokio::time::timeout(CALL_TIMEOUT, body).await {
        Ok(Ok(body)) => body.to_bytes(),
        Ok(Err(_)) => {
            return refused(&Refusal {
                status: StatusCode::PAYLOAD_TOO_LARGE,
                reason: "body exceeds 1 MiB or ended early",
                allow: None,
            });
        }
        Err(_) => return status_only(StatusCode::REQUEST_TIMEOUT),
    };
    let mut backend = HttpBackend {
        router,
        deadline: &deadline,
        malformed,
        session_proof,
        malformed_proof,
    };
    match crate::mcp::dispatch(&body, secret.map(Arc::new), &mut backend).await {
        McpReply::Json(value) => json(StatusCode::OK, &value),
        McpReply::Accepted => status_only(StatusCode::ACCEPTED),
    }
}
fn refused(refusal: &Refusal) -> Response<Full<Bytes>> {
    let mut response = json(
        refusal.status,
        &serde_json::json!({"error": refusal.reason}),
    );
    if let Some(allow) = refusal.allow {
        response
            .headers_mut()
            .insert(header::ALLOW, header::HeaderValue::from_static(allow));
    }
    if refusal.status == StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            header::HeaderValue::from_static("Bearer"),
        );
    }
    response
}

/// Every HTTP body uses the same escaping as the stdio MCP door, so invisible,
/// C1 and BiDi characters reach the client as JSON escapes, never literally,
/// and the body is exactly the size the MCP response budget measured.
fn json(status: StatusCode, value: &serde_json::Value) -> Response<Full<Bytes>> {
    let mut bytes = Vec::new();
    if se_types::terminal::write_json(&mut bytes, value).is_err() {
        return status_only(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let mut response = Response::new(Full::new(Bytes::from(bytes)));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

fn status_only(status: StatusCode) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = status;
    response
}

fn request_deadline() -> Result<Deadline> {
    Deadline::from_options(&ClientOptions {
        expected_generation: None,
        timeout: CALL_TIMEOUT,
        cancelled: Arc::new(AtomicBool::new(false)),
    })
}
