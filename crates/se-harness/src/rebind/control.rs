//! Fresh loopback HTTP connections and same-connection proof after a native restart.
use super::{control_proof, unreadable};
use crate::Deadline;
use base64::Engine;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Method, Request, StatusCode, body::Bytes, client::conn::http1, header};
use hyper_util::rt::TokioIo;
use se_types::{Result, Secret};
use serde::Deserialize;
use serde_json::Value;
use std::{net::SocketAddr, sync::Arc};
use url::{Position, Url};
use zeroize::Zeroizing;

pub(super) struct RestartProof {
    pub capability: Arc<Secret>,
    pub restart: [u8; 32],
}

fn failed() -> se_types::SeError {
    unreadable(
        "Grapt control proof",
        "the replacement service did not prove the restart capability; retry its original endpoint",
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofReply {
    mac: String,
}

fn challenge_request(
    proof: &RestartProof,
    challenge: &[u8; 32],
    authority: &str,
) -> Result<Request<Full<Bytes>>> {
    let body = serde_json::to_vec(
        &serde_json::json!({"restart_key":se_types::hex_lower(&proof.restart),
        "challenge":se_types::hex_lower(challenge)}),
    )
    .map_err(|_| failed())?;
    Request::builder()
        .method(Method::POST)
        .uri("/api/stateengine/rebind/challenge")
        .header(header::HOST, authority)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .map_err(|_| failed())
}

pub(super) fn response_limit(status: StatusCode) -> usize {
    if status.is_success() {
        8 * 1024 * 1024
    } else {
        65536
    }
}

type Sender = http1::SendRequest<Full<Bytes>>;
type TransportResult<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

// The service has a finite per-connection request budget. Never pool or
// replay a write, and keep any restart challenge on this exact socket.
async fn connect(address: SocketAddr) -> TransportResult<(Sender, Driver)> {
    let stream = tokio::net::TcpStream::connect(address).await?;
    stream.set_nodelay(true)?;
    let (sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
    Ok((sender, Driver(tokio::spawn(connection))))
}

pub(super) struct Operation<'a> {
    pub method: Method,
    pub url: &'a Url,
    pub body: Option<&'a Value>,
    pub credential: &'a Secret,
}

impl Operation<'_> {
    async fn send(
        self,
        sender: &mut Sender,
        verified_authority: Option<&str>,
    ) -> TransportResult<hyper::Response<hyper::body::Incoming>> {
        let encoded = Zeroizing::new(
            base64::engine::general_purpose::STANDARD.encode(self.credential.expose()),
        );
        let text = Zeroizing::new(format!("Basic {}", encoded.as_str()));
        let mut authorization = header::HeaderValue::from_str(&text)?;
        authorization.set_sensitive(true);
        let mut request = Request::builder()
            .method(self.method)
            .uri(&self.url[Position::BeforePath..])
            .header(header::AUTHORIZATION, authorization);
        if let Some(authority) = verified_authority {
            request = request.header(header::HOST, authority);
        } else {
            request = request
                .header(header::HOST, self.url.authority())
                .header(header::ACCEPT, "*/*");
        }
        if self.body.is_some() || verified_authority.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        let payload = self
            .body
            .map(serde_json::to_vec)
            .transpose()?
            .unwrap_or_default();
        let request = request.body(Full::new(Bytes::from(payload)))?;
        // After a challenge the driver must finish processing its response first.
        sender.ready().await?;
        Ok(sender.send_request(request).await?)
    }

    pub(super) async fn start(
        self,
        address: SocketAddr,
    ) -> TransportResult<(hyper::Response<hyper::body::Incoming>, Driver)> {
        let (mut sender, driver) = connect(address).await?;
        Ok((self.send(&mut sender, None).await?, driver))
    }
}

pub(super) async fn verified(
    address: SocketAddr,
    proof: &RestartProof,
    operation: Option<Operation<'_>>,
    deadline: &Deadline,
) -> Result<Value> {
    let authority = address.to_string();
    let until = tokio::time::Instant::from_std(deadline.at());
    let (mut sender, mut driver) = tokio::time::timeout_at(until, connect(address))
        .await
        .map_err(|_| failed())?
        .map_err(|_| failed())?;
    let result = tokio::time::timeout_at(until, async {
        let mut challenge = [0u8; 32];
        se_proc::fill_entropy(&mut challenge).map_err(|_| failed())?;
        let request = challenge_request(proof, &challenge, &authority)?;
        sender.ready().await.map_err(|_| failed())?;
        let response = sender.send_request(request).await.map_err(|_| failed())?;
        if !response.status().is_success() {
            return Err(failed());
        }
        let body = Limited::new(response.into_body(), 4096)
            .collect()
            .await
            .map_err(|_| failed())?
            .to_bytes();
        let response: ProofReply = serde_json::from_slice(&body).map_err(|_| failed())?;
        control_proof::verify(&proof.capability, &proof.restart, &challenge, &response.mac)?;
        let Some(operation) = operation else {
            return Ok(Value::Null);
        };
        let response = operation
            .send(&mut sender, Some(&authority))
            .await
            .map_err(|_| failed())?;
        let status = response.status();
        let body = Limited::new(response.into_body(), response_limit(status))
            .collect()
            .await
            .map_err(|_| failed())?
            .to_bytes();
        if !status.is_success() {
            return Err(unreadable(
                "Grapt authenticated control",
                format!("HTTP {status}; retain the original operation for readback"),
            ));
        }
        if status == StatusCode::NO_CONTENT && body.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&body)
            .map_err(|_| unreadable("Grapt control JSON", "the response was not valid JSON"))
    })
    .await
    .map_err(|_| failed())
    .and_then(|value| value);
    drop(sender);
    driver.0.abort();
    let _ = (&mut driver.0).await;
    result
}

pub(super) struct Driver(tokio::task::JoinHandle<std::result::Result<(), hyper::Error>>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
#[path = "../../tests/support/rebind_control.rs"]
mod tests;
