use super::control_rebind::{Operation, response_limit, verified};
use super::{
    Acceptance, CapabilityRepair, NoticeBinding, ServiceIdentity, registration_fields, unreadable,
};
use crate::Deadline;
use http_body_util::BodyExt;
use hyper::{Method, StatusCode};
use se_types::{Result, Secret};
use serde_json::Value;
use std::{collections::BTreeSet, io::Read, net::SocketAddr, path::Path, sync::Arc};
use tokio::time::timeout_at;
use url::Url;

fn transport_reason(error: &dyn std::error::Error) -> String {
    let mut reason = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        reason.push_str(": ");
        reason.push_str(&cause.to_string());
        source = cause.source();
    }
    reason
}

fn private_reason(reason: impl AsRef<str>, secret: &str, body: Option<&Value>) -> String {
    let mut reason = reason.as_ref().replace(secret, "[credential]");
    if let Some(capability) = body
        .and_then(|body| body.get("capability"))
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
    {
        reason = reason.replace(capability, "[capability]");
    }
    reason
}

/// Authenticated loopback-only reader/control. No ambient proxies, redirects,
/// credential-bearing URLs, implicit retries or alternate endpoints are used.
pub struct Control {
    endpoint: Url,
    credential: Arc<Secret>,
    address: SocketAddr,
    restart: Option<super::control_rebind::RestartProof>,
}
impl Control {
    pub async fn release_restart(
        &self,
        project: &se_types::ProjectId,
        agent: &se_types::AgentId,
        deadline: &Deadline,
    ) -> Result<()> {
        let proof = self
            .restart
            .as_ref()
            .ok_or_else(|| unreadable("Grapt release", "restart proof is absent"))?;
        let mut nonce = [0u8; 32];
        se_proc::fill_entropy(&mut nonce)
            .map_err(|_| unreadable("Grapt release", "nonce unavailable"))?;
        let mac = super::control_proof::release_mac(
            &proof.capability,
            &proof.restart,
            &nonce,
            project.as_str(),
            agent.as_str(),
        )?;
        let body = serde_json::json!({"project_id":project,"agent_id":agent,"restart_key":se_types::hex_lower(&proof.restart),"nonce":se_types::hex_lower(&nonce),"mac":mac});
        let response = self
            .request(
                Method::POST,
                &["api", "stateengine", "rebind", "release"],
                Some(&body),
                deadline,
            )
            .await?;
        if response.get("released").and_then(Value::as_bool) != Some(true) {
            return Err(unreadable(
                "Grapt release",
                "the seat release was not confirmed",
            ));
        }
        let signature = response
            .get("mac")
            .and_then(Value::as_str)
            .ok_or_else(|| unreadable("Grapt release", "release proof is absent"))?;
        super::control_proof::verify_release(&proof.capability, &proof.restart, &nonce, signature)
    }
    pub async fn require_unprovisioned_idle(&self, deadline: &Deadline) -> Result<()> {
        if self.read(&["api", "health"], deadline).await?.is_null() {
            return Err(shutdown_refusal(
                "authenticated health is empty; service retained",
            ));
        }
        self.require_idle(deadline).await
    }

    pub async fn require_idle(&self, deadline: &Deadline) -> Result<()> {
        if self.is_idle(deadline).await? {
            Ok(())
        } else {
            Err(shutdown_refusal(
                "active execution inventory is nonempty; service retained",
            ))
        }
    }

    pub async fn is_idle(&self, deadline: &Deadline) -> Result<bool> {
        let active = self.read(&["api", "session", "active"], deadline).await?;
        let rows = active
            .get("data")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                shutdown_refusal("active execution inventory is unreadable; service retained")
            })?;
        Ok(rows.is_empty())
    }

    pub async fn require_no_pending_permissions(
        &self,
        session: &str,
        deadline: &Deadline,
    ) -> Result<()> {
        if session.is_empty() {
            return Err(shutdown_refusal(
                "Grapt conversation id is absent; service retained",
            ));
        }
        let permissions = self
            .read(&["api", "session", session, "permission"], deadline)
            .await?;
        if permissions["hasMore"] != false {
            return Err(shutdown_refusal(
                "Grapt permission inventory is incomplete; service retained",
            ));
        }
        let rows = permissions["data"].as_array().ok_or_else(|| {
            shutdown_refusal("Grapt permissions array is absent; service retained")
        })?;
        for permission in rows {
            match permission.get("status").and_then(Value::as_str) {
                Some("pending") => {
                    return Err(shutdown_refusal(
                        "Grapt session has a pending tool permission; service retained",
                    ));
                }
                Some("suspended") => {
                    return Err(shutdown_refusal(
                        "Grapt session has a suspended permission; service retained",
                    ));
                }
                Some("approved" | "denied" | "rejected" | "replied") => (),
                _ => {
                    return Err(shutdown_refusal(
                        "Grapt permission status is absent or unsupported; service retained",
                    ));
                }
            }
        }
        Ok(())
    }

    pub async fn put_session_capability(
        &self,
        session: &str,
        credential: &Secret,
        config: &Path,
        deadline: &Deadline,
    ) -> Result<()> {
        let capability = std::str::from_utf8(credential.expose())
            .map_err(|cause| unreadable("Grapt capability", cause))?;
        let config = config.to_str().ok_or_else(|| {
            unreadable(
                "Grapt policy binding",
                "the control API requires a UTF-8 path",
            )
        })?;
        self.request(
            Method::PUT,
            &["api", "session", session, "stateengine", "capability"],
            Some(&serde_json::json!({"capability":capability,"configPath":config})),
            deadline,
        )
        .await?;
        Ok(())
    }

    pub fn open(profile: &Path, endpoint: &str) -> Result<Self> {
        let endpoint = Url::parse(endpoint).map_err(|e| unreadable("Grapt endpoint", e))?;
        let Some(address) = endpoint
            .host_str()
            .and_then(|host| host.trim_matches(['[', ']']).parse().ok())
            .zip(endpoint.port_or_known_default())
            .map(|(ip, port)| SocketAddr::new(ip, port))
            .filter(|address| address.ip().is_loopback() && address.port() != 0)
            .filter(|_| {
                endpoint.scheme() == "http"
                    && endpoint.username().is_empty()
                    && endpoint.password().is_none()
                    && endpoint.query().is_none()
                    && endpoint.fragment().is_none()
                    && endpoint.path() == "/"
            })
        else {
            return Err(unreadable(
                "Grapt endpoint",
                "an exact loopback HTTP origin without credentials or routing suffixes is required",
            ));
        };
        let files = se_proc::NativeProfileFiles::open(profile)
            .map_err(|e| unreadable("Grapt private profile", e))?;
        let mut file = files
            .readback(&profile.join("basic.credential"))
            .map_err(|e| unreadable("Grapt credential", e))?
            .ok_or_else(|| {
                unreadable("Grapt credential", "private service credential is absent")
            })?;
        // Capacity past the take bound: no regrowth strands an unzeroized copy.
        let mut credential = zeroize::Zeroizing::new(Vec::with_capacity(514));
        Read::by_ref(&mut file)
            .take(513)
            .read_to_end(&mut credential)
            .map_err(|e| unreadable("Grapt credential", e))?;
        if credential.last() == Some(&b'\n') {
            credential.pop();
        }
        if credential.is_empty()
            || credential.len() > 512
            || credential.iter().any(|byte| byte.is_ascii_control())
        {
            return Err(unreadable(
                "Grapt credential",
                "invalid bounded private credential",
            ));
        }
        let text = std::str::from_utf8(&credential)
            .map_err(|_| unreadable("Grapt credential", "credential is not UTF-8"))?;
        if text
            .split_once(':')
            .is_none_or(|(user, secret)| user.is_empty() || secret.is_empty())
        {
            return Err(unreadable(
                "Grapt credential",
                "credential has no username or secret",
            ));
        }
        Ok(Self {
            endpoint,
            credential: Arc::new(Secret::new(std::mem::take(&mut *credential))?),
            address,
            restart: None,
        })
    }
    pub fn for_restart(
        profile: &Path,
        endpoint: &str,
        capability: Secret,
        restart: [u8; 32],
    ) -> Result<Self> {
        let mut control = Self::open(profile, endpoint)?;
        control.restart = Some(super::control_rebind::RestartProof {
            capability: Arc::new(capability),
            restart,
        });
        Ok(control)
    }

    pub async fn verify_restart(&self, deadline: &Deadline) -> Result<()> {
        let proof = self
            .restart
            .as_ref()
            .ok_or_else(|| unreadable("Grapt control proof", "restart proof is absent"))?;
        verified(self.address, proof, None, deadline).await?;
        Ok(())
    }

    pub async fn read(&self, segments: &[&str], deadline: &Deadline) -> Result<Value> {
        self.request(Method::GET, segments, None, deadline).await
    }
    pub async fn request(
        &self,
        method: Method,
        segments: &[&str],
        body: Option<&Value>,
        deadline: &Deadline,
    ) -> Result<Value> {
        self.request_query(method, segments, body, &[], deadline)
            .await
    }
    pub async fn messages(
        &self,
        session: &str,
        cursor: Option<&str>,
        deadline: &Deadline,
    ) -> Result<Value> {
        let mut query = vec![("limit", "100")];
        if let Some(cursor) = cursor {
            if cursor.len() > 1024 {
                return Err(unreadable("Grapt message cursor", "cursor exceeds one KiB"));
            }
            query.push(("cursor", cursor));
        } else {
            query.push(("order", "asc"));
        }
        self.request_query(
            Method::GET,
            &["api", "session", session, "message"],
            None,
            &query,
            deadline,
        )
        .await
    }
    async fn request_query(
        &self,
        method: Method,
        segments: &[&str],
        body: Option<&Value>,
        query: &[(&str, &str)],
        deadline: &Deadline,
    ) -> Result<Value> {
        let mut url = self.endpoint.clone();
        url.path_segments_mut()
            .map_err(|_| unreadable("Grapt route", "origin cannot accept a route"))?
            .clear()
            .extend(segments);
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query.iter().copied());
        }
        let request = Operation {
            method,
            url: &url,
            body,
            credential: &self.credential,
        };
        if let Some(proof) = &self.restart {
            return verified(self.address, proof, Some(request), deadline).await;
        }
        let credential = std::str::from_utf8(self.credential.expose())
            .map_err(|_| unreadable("Grapt credential", "invalid retained encoding"))?;
        let (_, secret) = credential
            .split_once(':')
            .ok_or_else(|| unreadable("Grapt credential", "invalid retained fields"))?;
        let operation = format!("{} {}", request.method, url.path());
        let failure = |reason: &str| {
            let detail = format!("{operation}: error sending request: {reason}");
            unreadable(
                "Grapt authenticated control",
                private_reason(detail, secret, body),
            )
        };
        deadline.remaining()?;
        let until = deadline.at().into();
        let (response, _driver) = timeout_at(until, request.start(self.address))
            .await
            .map_err(|_| failure("operation timed out"))?
            .map_err(|e| failure(&transport_reason(e.as_ref())))?;
        let status = response.status();
        let limit = response_limit(status);
        let mut bytes = Vec::new();
        let mut incoming = response.into_body();
        let read_error = |error: &dyn std::error::Error| {
            let detail = format!("error decoding response body: {}", transport_reason(error));
            unreadable("Grapt control read", private_reason(detail, secret, body))
        };
        while let Some(frame) = timeout_at(until, incoming.frame())
            .await
            .map_err(|error| read_error(&error))?
        {
            let frame = frame.map_err(|error| read_error(&error))?;
            let Ok(chunk) = frame.into_data() else {
                continue;
            };
            deadline.remaining()?;
            if chunk.len() > limit.saturating_sub(bytes.len()) {
                return Err(unreadable(
                    "Grapt control read",
                    format!(
                        "HTTP {status} response exceeds its {limit}-byte bound; no prefix is accepted"
                    ),
                ));
            }
            bytes.extend_from_slice(&chunk);
        }
        deadline.remaining()?;
        if !status.is_success() {
            let value = serde_json::from_slice::<Value>(&bytes).map_err(|error| unreadable("Grapt control error response",format!("HTTP {status}; structured error unreadable: {error}; retain the original operation identity")))?;
            let reason = value
                .get("message")
                .or_else(|| value.get("reason"))
                .and_then(Value::as_str)
                .filter(|reason| reason.len() <= 2048 && !reason.chars().any(char::is_control));
            let reason = private_reason(
                reason.unwrap_or("The service supplied no bounded public reason"),
                secret,
                body,
            );
            return Err(unreadable(
                "Grapt authenticated control",
                format!(
                    "{operation}: HTTP {status}: {reason}; the original operation remains unconfirmed; retain its identity for readback"
                ),
            ));
        }
        if status == StatusCode::NO_CONTENT && bytes.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&bytes).map_err(|e| unreadable("Grapt control JSON", e))
    }
    pub async fn binding(&self, session: &str, deadline: &Deadline) -> Result<NoticeBinding> {
        let value = self
            .read(
                &["api", "session", session, "stateengine", "notice"],
                deadline,
            )
            .await?;
        let binding: NoticeBinding =
            serde_json::from_value(value).map_err(|e| unreadable("Grapt notice binding", e))?;
        binding.service.validate()?;
        if binding.session_id != session {
            return Err(unreadable(
                "Grapt notice binding",
                "the authenticated response names another session",
            ));
        }
        Ok(binding)
    }
    /// Release one retained stop exactly once. The caller persists the original
    /// coordinates first and reconciles uncertain responses through binding().
    pub async fn release_hold(&self, held: &NoticeBinding, deadline: &Deadline) -> Result<()> {
        let (target, binding, hold) = held.require_held()?;
        let value = self.request(Method::POST,
            &["api", "session", &held.session_id, "stateengine", "resume"],
            Some(&serde_json::json!({"holdID":hold,"targetID":target,"binding":binding,"service":held.service})),
            deadline).await?;
        let released: NoticeBinding =
            serde_json::from_value(value).map_err(|e| unreadable("Grapt hold release", e))?;
        released.require_released(held)
    }
    pub async fn acceptance(
        &self,
        service: &ServiceIdentity,
        session: &str,
        input: &str,
        deadline: &Deadline,
    ) -> Result<Acceptance> {
        let value = self
            .read(&["api", "session", session, "input", input], deadline)
            .await?;
        let receipt: Acceptance =
            serde_json::from_value(value).map_err(|e| unreadable("Grapt input readback", e))?;
        service.require_same(&receipt.service)?;
        Ok(receipt)
    }
    /// Offer exactly once. Callers retain an uncertain flight and query its
    /// original key; this method contains no write retry or replacement key.
    pub async fn offer_notice(
        &self,
        binding: &NoticeBinding,
        input: &str,
        messages: &[String],
        deadline: &Deadline,
    ) -> Result<Acceptance> {
        let (target, fingerprint) = binding.require_ready()?;
        let unique: BTreeSet<_> = messages.iter().collect();
        if messages.is_empty()
            || messages.len() > 32
            || unique.len() != messages.len()
            || messages
                .iter()
                .any(|id| id.is_empty() || id.len() > 256 || id.chars().any(char::is_control))
        {
            return Err(unreadable(
                "Grapt notice",
                "one to thirty-two distinct bounded committed source IDs are required",
            ));
        }
        let body = serde_json::json!({
            "id":input,"targetID":target,"binding":fingerprint,"messages":messages,
            "incarnation":binding.service.incarnation,"serviceInstance":binding.service.service_instance,
            "generation":binding.service.generation,"registrationVersion":binding.service.registration_version,
        });
        let value = self
            .request(
                Method::POST,
                &[
                    "api",
                    "session",
                    &binding.session_id,
                    "stateengine",
                    "notice",
                ],
                Some(&body),
                deadline,
            )
            .await?;
        let receipt: Acceptance =
            serde_json::from_value(value).map_err(|e| unreadable("Grapt notice acceptance", e))?;
        binding.service.require_same(&receipt.service)?;
        Ok(receipt)
    }
}

pub fn service_registration(profile: &std::path::Path) -> Result<Option<Vec<u8>>> {
    let path = profile.join("registration");
    let Some(mut pin) = se_proc::NativeSourcePin::open(&path)
        .map_err(|e| unreadable("Grapt registration read", e))?
    else {
        return Ok(None);
    };
    let raw = pin
        .read_at(0, 8513)
        .map_err(|e| unreadable("Grapt registration read", e))?;
    if !raw.end_of_file || raw.bytes.len() > 8512 {
        return Err(unreadable(
            "Grapt registration read",
            "registration exceeds its complete-read bound",
        ));
    }
    pin.validate_path(&path)
        .map_err(|e| unreadable("Grapt registration custody", e))?;
    registration_fields(&raw.bytes)?;
    Ok(Some(raw.bytes))
}

impl CapabilityRepair {
    pub async fn apply(
        mut self,
        control: &Control,
        credential: &Secret,
        config: &Path,
        deadline: &Deadline,
    ) -> Result<Self> {
        let session = self.before.session_id.as_str();
        let sent = control
            .put_session_capability(session, credential, config, deadline)
            .await;
        let observed = control.binding(session, deadline).await.and_then(|after| {
            self.before.service.require_same(&after.service)?;
            after.require_bound()?;
            Ok(after)
        });
        self.after = Some(match (sent, observed) {
            (Ok(()), Ok(after)) => after,
            (Err(write), Ok(after)) => {
                self.write_failure = Some(write.body);
                after
            }
            (Err(write), Err(read)) => return Err(read.with_cause(write)),
            (Ok(_), Err(read)) => return Err(read),
        });
        Ok(self)
    }
}

// Preserve the coordinator's existing shutdown diagnostic encoding.
fn shutdown_refusal(reason: &str) -> se_types::SeError {
    se_core::scope::unreadable("Grapt service shutdown", &format!("{reason:?}"))
}
