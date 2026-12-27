//! Common challenge MAC. Native peer/owner provenance comes from se-proc;
//! session/launch revocation and operation admission stay in the runtime.
use super::endpoint::VersionWire;
use super::wire::{MAX_ENDPOINT_BYTES, MAX_FRAME_BYTES, decode_json, encode_frame, encode_json};
pub use crate::connection_hello::{decode_server_hello, encode_server_hello};
use crate::{EndpointRecord, ServerChallenge};
use hmac::{Hmac, KeyInit, Mac};
use se_types::{Result, SeError, Secret};
use serde::de;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::num::NonZeroU32;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengeWire {
    version: VersionWire,
    #[serde(deserialize_with = "super::endpoint::deserialize_epoch")]
    epoch: se_types::HostEpoch,
    nonce: [u8; 32],
    image_sha256: se_types::Sha256,
}
#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum ChallengeReply {
    Challenge(ChallengeWire),
    Refused { error: se_types::ErrorEnvelope },
}
pub fn encode_challenge(challenge: &ServerChallenge) -> Result<super::wire::WireBytes> {
    encode_frame(
        &ChallengeWire {
            version: challenge.version.into(),
            epoch: challenge.epoch.clone(),
            nonce: challenge.nonce,
            image_sha256: challenge.image_sha256,
        },
        MAX_ENDPOINT_BYTES,
    )
}
/// Called after native server proof. These fields must also match the protected
/// routing record; their JSON cannot substitute for OS peer/start/image proof.
pub fn decode_challenge(bytes: &[u8], expected: &EndpointRecord) -> Result<ServerChallenge> {
    let wire = match decode_json::<ChallengeReply>(bytes, MAX_ENDPOINT_BYTES)? {
        ChallengeReply::Challenge(wire) => wire,
        ChallengeReply::Refused { error } => return Err(error.body().clone().into()),
    };
    let challenge = ServerChallenge {
        version: wire.version.into(),
        epoch: wire.epoch,
        nonce: wire.nonce,
        image_sha256: wire.image_sha256,
    };
    if challenge.epoch != expected.epoch
        || challenge.image_sha256 != expected.image_sha256
        || challenge.version != expected.api
    {
        return Err(refused(
            "challenge differs from the verified native server record",
        ));
    }
    Ok(challenge)
}

pub(crate) fn validate_capabilities(capabilities: &[String]) -> Result<()> {
    if capabilities.len() > crate::MAX_CAPABILITIES {
        return Err(refused("too many capabilities (max 32)"));
    }
    for cap in capabilities {
        if cap.is_empty()
            || cap.len() > crate::MAX_CAPABILITY_LEN
            || !cap
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(refused("invalid capability name"));
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct HelloRef<'a> {
    version: VersionWire,
    expected_generation: Option<se_types::Generation>,
    maximum_reply_bytes: NonZeroU32,
    authority: AuthorityRef<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_capabilities: Option<&'a [String]>,
}
pub fn encode_client_hello(hello: &crate::ClientHello) -> Result<super::wire::WireBytes> {
    if hello.maximum_reply_bytes.get() as usize > MAX_FRAME_BYTES {
        return Err(refused("reply cap exceeds 1 MiB"));
    }
    if let Some(caps) = hello.client_capabilities.as_deref() {
        validate_capabilities(caps)?;
    }
    encode_frame(
        &HelloRef {
            version: hello.version.into(),
            expected_generation: hello.expected_generation,
            maximum_reply_bytes: hello.maximum_reply_bytes,
            authority: (&hello.authority).into(),
            client_capabilities: hello.client_capabilities.as_deref(),
        },
        MAX_ENDPOINT_BYTES,
    )
}

/// Negotiation alone confers no authority; runtime admission validates the
/// presented credential and rechecks revocation/scope for every request.
#[cfg(feature = "listener")]
pub(crate) fn negotiate_hello_with_store(
    hello: &crate::ClientHello,
    endpoint: &EndpointRecord,
    server_cap: NonZeroU32,
    store_id: Option<&str>,
) -> Result<crate::ServerHello> {
    if hello.version != endpoint.api {
        return Err(SeError::new(se_types::Detail::ApiVersionUnsupported(
            se_types::details::ApiVersionUnsupported {
                client: format!("{}.{}", hello.version.major, hello.version.minor),
                host: format!("{}.{}", endpoint.api.major, endpoint.api.minor),
            },
        )));
    }
    if hello
        .expected_generation
        .is_some_and(|generation| generation != endpoint.generation)
    {
        return Err(refused(
            "expected runtime generation is stale; rediscover without replacing the request key",
        ));
    }
    let effective = hello
        .maximum_reply_bytes
        .min(server_cap)
        .get()
        .min(MAX_FRAME_BYTES as u32);
    let maximum_reply_bytes =
        NonZeroU32::new(effective).ok_or_else(|| refused("invalid reply cap"))?;
    let negotiated_caps = hello.client_capabilities.is_some();
    Ok(crate::ServerHello {
        version: endpoint.api,
        epoch: endpoint.epoch.clone(),
        generation: endpoint.generation,
        maximum_reply_bytes,
        lease: None,
        package_version: negotiated_caps.then(|| endpoint.package_version.clone()),
        store_id: negotiated_caps
            .then(|| store_id.map(str::to_owned))
            .flatten(),
        capabilities: negotiated_caps.then(|| {
            crate::HOST_CAPABILITIES
                .iter()
                .map(|cap| (*cap).to_owned())
                .collect()
        }),
    })
}
#[derive(Serialize)]
struct HelloRefusal<'a> {
    error: &'a se_types::ErrorEnvelope,
}
pub fn encode_hello_refusal(error: &se_types::ErrorEnvelope) -> Result<super::wire::WireBytes> {
    encode_frame(&HelloRefusal { error }, MAX_ENDPOINT_BYTES)
}
#[derive(Clone, Copy)]
pub enum ProofDomain {
    Owner,
    RuntimeStop,
}
impl ProofDomain {
    fn bytes(self) -> &'static [u8] {
        match self {
            Self::Owner => b"se.ipc.owner/v1",
            Self::RuntimeStop => b"se.runtime.stop/v1",
        }
    }
}

pub(crate) fn refused(reason: &str) -> SeError {
    SeError::new(se_types::Detail::CapabilityInvalid(
        se_types::details::CapabilityInvalid {
            subject: "local IPC proof".into(),
            reason: reason.into(),
            next_step: "Reconnect to the verified local runtime with the original request key"
                .into(),
        },
    ))
}

pub fn fresh_nonce() -> Result<[u8; 32]> {
    let mut nonce = [0; 32];
    se_proc::fill_entropy(&mut nonce).map_err(|_| refused("OS randomness is unavailable"))?;
    Ok(nonce)
}

fn field(mac: &mut Hmac<Sha256>, bytes: &[u8]) -> Result<()> {
    let length = u32::try_from(bytes.len()).map_err(|_| refused("proof field is oversized"))?;
    mac.update(&length.to_be_bytes());
    mac.update(bytes);
    Ok(())
}

fn mac_state(
    key: &Secret,
    domain: ProofDomain,
    challenge: &ServerChallenge,
    client_nonce: &[u8; 32],
    verified_peer: &[u8],
) -> Result<Hmac<Sha256>> {
    if key.expose().len() < 32
        || verified_peer.is_empty()
        || verified_peer.len() > MAX_ENDPOINT_BYTES
    {
        return Err(refused(
            "missing native peer binding or invalid machine key",
        ));
    }
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key.expose()).map_err(|_| refused("invalid machine key"))?;
    field(&mut mac, domain.bytes())?;
    let mut version = [0; 4];
    version[..2].copy_from_slice(&challenge.version.major.to_be_bytes());
    version[2..].copy_from_slice(&challenge.version.minor.to_be_bytes());
    field(&mut mac, &version)?;
    // Explicitly sort objects: serde_json's preserve_order feature can be
    // enabled by an embedding consumer without changing this proof encoding.
    let mut epoch =
        serde_json::to_value(&challenge.epoch).map_err(|_| refused("invalid host epoch"))?;
    sort_objects(&mut epoch);
    field(
        &mut mac,
        encode_json(&epoch, MAX_ENDPOINT_BYTES)?.as_bytes(),
    )?;
    field(&mut mac, challenge.image_sha256.as_bytes())?;
    field(&mut mac, &challenge.nonce)?;
    field(&mut mac, client_nonce)?;
    field(&mut mac, verified_peer)?;
    Ok(mac)
}

/// The binding is canonical native peer identity, never a peer ID from JSON.
/// This function creates bytes only; it grants no owner or operation authority.
pub fn create_owner_mac(
    key: &Secret,
    domain: ProofDomain,
    challenge: &ServerChallenge,
    client_nonce: &[u8; 32],
    verified_peer: &[u8],
) -> Result<Secret> {
    Secret::new(
        mac_state(key, domain, challenge, client_nonce, verified_peer)?
            .finalize()
            .into_bytes()
            .to_vec(),
    )
}

pub fn verify_owner_mac(
    key: &Secret,
    domain: ProofDomain,
    challenge: &ServerChallenge,
    client_nonce: &[u8; 32],
    verified_peer: &[u8],
    supplied: &Secret,
) -> Result<()> {
    mac_state(key, domain, challenge, client_nonce, verified_peer)?
        .verify_slice(supplied.expose())
        .map_err(|_| refused("machine proof does not match this channel challenge"))
}

/// One-use challenge state retained by one accepted native channel. Taking the
/// challenge consumes it even when the subsequent proof fails.
pub struct OwnerChallenge {
    challenge: Option<ServerChallenge>,
    domain: ProofDomain,
}
impl OwnerChallenge {
    #[cfg(feature = "listener")]
    pub(crate) fn stop_domain(&mut self) {
        self.domain = ProofDomain::RuntimeStop;
    }
    pub fn begin(endpoint: &EndpointRecord, domain: ProofDomain) -> Result<Self> {
        Ok(Self {
            challenge: Some(ServerChallenge {
                version: endpoint.api,
                epoch: endpoint.epoch.clone(),
                image_sha256: endpoint.image_sha256,
                nonce: fresh_nonce()?,
            }),
            domain,
        })
    }
    pub fn challenge(&self) -> Result<&ServerChallenge> {
        self.challenge
            .as_ref()
            .ok_or_else(|| refused("challenge was already consumed"))
    }
    pub fn verify(
        &mut self,
        key: &Secret,
        client_nonce: &[u8; 32],
        verified_peer: &[u8],
        supplied: &Secret,
    ) -> Result<()> {
        let challenge = self
            .challenge
            .take()
            .ok_or_else(|| refused("challenge was already consumed"))?;
        verify_owner_mac(
            key,
            self.domain,
            &challenge,
            client_nonce,
            verified_peer,
            supplied,
        )
    }
}

fn sort_objects(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            let mut fields: Vec<_> = std::mem::take(map).into_iter().collect();
            fields.sort_by(|(left, _), (right, _)| left.cmp(right));
            for (key, mut value) in fields {
                sort_objects(&mut value);
                map.insert(key, value);
            }
        }
        serde_json::Value::Array(values) => values.iter_mut().for_each(sort_objects),
        _ => (),
    }
}

/// Secret serialization is confined to protected IPC frames, never implemented
/// on Secret itself and never used for endpoint records or diagnostics.
pub(crate) mod secret_bytes {
    use super::*;
    pub fn serialize<S: serde::Serializer>(
        secret: &se_types::Secret,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        secret.expose().serialize(serializer)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        decoder: D,
    ) -> std::result::Result<se_types::Secret, D::Error> {
        struct SecretVisitor;
        impl<'de> de::Visitor<'de> for SecretVisitor {
            type Value = se_types::Secret;
            fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                out.write_str("1..65536 protected credential bytes")
            }
            fn visit_seq<A: de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                // JSON has no sequence length hint. Most credentials fit in
                // the first slab; wipe it before releasing it on overflow.
                let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(128));
                while let Some(byte) = seq.next_element::<u8>()? {
                    if bytes.len() == 65536 {
                        return Err(de::Error::custom("credential exceeds protected byte bound"));
                    }
                    if bytes.len() == bytes.capacity() {
                        let mut full = zeroize::Zeroizing::new(Vec::with_capacity(65536));
                        full.extend_from_slice(&bytes);
                        bytes = full;
                    }
                    bytes.push(byte);
                }
                se_types::Secret::new(std::mem::take(&mut *bytes)).map_err(de::Error::custom)
            }
        }
        decoder.deserialize_seq(SecretVisitor)
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", content = "proof", rename_all = "snake_case")]
pub(crate) enum AuthorityRef<'a> {
    OwnerProof {
        nonce: &'a [u8; 32],
        #[serde(serialize_with = "secret_bytes::serialize")]
        mac: &'a se_types::Secret,
    },
    Session(#[serde(serialize_with = "secret_bytes::serialize")] &'a se_types::Secret),
    Launch(#[serde(serialize_with = "secret_bytes::serialize")] &'a se_types::Secret),
    GuestBootstrap(&'a se_types::NativePath),
    SessionBootstrap(#[serde(serialize_with = "secret_bytes::serialize")] &'a se_types::Secret),
    Lease(#[serde(serialize_with = "secret_bytes::serialize")] &'a se_types::Secret),
    ExternalClaim(&'a crate::external::ExternalClaimBootstrap),
    ExternalSession(#[serde(serialize_with = "secret_bytes::serialize")] &'a se_types::Secret),
}
impl<'a> From<&'a crate::PresentedAuthority> for AuthorityRef<'a> {
    fn from(authority: &'a crate::PresentedAuthority) -> Self {
        match authority {
            crate::PresentedAuthority::OwnerProof { nonce, mac } => Self::OwnerProof { nonce, mac },
            crate::PresentedAuthority::Session(token) => Self::Session(token),
            crate::PresentedAuthority::Launch(token) => Self::Launch(token),
            crate::PresentedAuthority::GuestBootstrap(cwd) => Self::GuestBootstrap(cwd),
            crate::PresentedAuthority::SessionBootstrap(token) => Self::SessionBootstrap(token),
            crate::PresentedAuthority::Lease(token) => Self::Lease(token),
            crate::PresentedAuthority::ExternalClaim(claim) => Self::ExternalClaim(claim),
            crate::PresentedAuthority::ExternalSession(token) => Self::ExternalSession(token),
        }
    }
}
#[derive(Deserialize)]
#[serde(transparent)]
pub(crate) struct ProtectedSecret(
    #[serde(deserialize_with = "secret_bytes::deserialize")] se_types::Secret,
);

impl ProtectedSecret {
    pub(crate) fn into_secret(self) -> se_types::Secret {
        self.0
    }
}

#[derive(Deserialize)]
#[serde(
    tag = "kind",
    content = "proof",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub(crate) enum AuthorityWire {
    OwnerProof {
        nonce: [u8; 32],
        #[serde(deserialize_with = "secret_bytes::deserialize")]
        mac: se_types::Secret,
    },
    Session(ProtectedSecret),
    Launch(ProtectedSecret),
    GuestBootstrap(se_types::NativePath),
    SessionBootstrap(ProtectedSecret),
    Lease(ProtectedSecret),
    ExternalClaim(Box<crate::external::ExternalClaimBootstrap>),
    ExternalSession(ProtectedSecret),
}
impl From<AuthorityWire> for crate::PresentedAuthority {
    fn from(authority: AuthorityWire) -> Self {
        match authority {
            AuthorityWire::OwnerProof { nonce, mac } => Self::OwnerProof { nonce, mac },
            AuthorityWire::Session(token) => Self::Session(token.0),
            AuthorityWire::Launch(token) => Self::Launch(token.0),
            AuthorityWire::GuestBootstrap(cwd) => Self::GuestBootstrap(cwd),
            AuthorityWire::SessionBootstrap(token) => Self::SessionBootstrap(token.0),
            AuthorityWire::Lease(token) => Self::Lease(token.0),
            AuthorityWire::ExternalClaim(claim) => Self::ExternalClaim(claim),
            AuthorityWire::ExternalSession(token) => Self::ExternalSession(token.0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{ClientOptions, lease::Deadline, wire};
    use std::sync::{Arc, atomic::AtomicBool};

    #[test]
    fn hello_refusal_roundtrips_through_challenge_reader() -> Result<()> {
        let peer_error = SeError::new(se_types::Detail::IpcUnavailable(
            se_types::details::IpcUnavailable {
                endpoint: "protected local endpoint".into(),
                reason: "access denied inspecting IPC peer process; run from the same non-elevated user session".into(),
            },
        ));
        let envelope =
            se_types::ErrorEnvelope::new(peer_error.body.clone(), &se_types::RenderCx::default())?;
        let frame = encode_hello_refusal(&envelope)?;
        let deadline = Deadline::from_options(&ClientOptions {
            expected_generation: None,
            timeout: std::time::Duration::from_secs(5),
            cancelled: Arc::new(AtomicBool::new(false)),
        })?;
        let mut reader = std::io::Cursor::new(frame.as_bytes());
        let payload = wire::read_payload_bounded(&mut reader, MAX_ENDPOINT_BYTES, &deadline)?;
        let owner = se_types::ProcessInstance::from_observation(se_types::ProcessFields {
            machine: se_types::MachineId::new("machine-test")?,
            boot: se_types::BootId::new("boot-test")?,
            pid: NonZeroU32::new(1).ok_or_else(|| SeError::invalid("pid", "nonzero"))?,
            started: se_types::StartIdentity::Linux { start_ticks: 1 },
            executable: se_types::NativePath::from_encoded(se_types::PathEncoding::UnixBytes(
                b"/usr/bin/se".to_vec(),
            ))?,
            argv_sha256: se_types::Sha256::from_bytes([1; 32]),
        })?;
        let endpoint = EndpointRecord {
            schema: 1,
            address: crate::IpcEndpoint::UnixSocket(se_types::NativePath::from_encoded(
                se_types::PathEncoding::UnixBytes(b"/tmp/se-test.sock".to_vec()),
            )?),
            epoch: se_types::HostEpoch {
                owner,
                generation: se_types::HostGeneration::new(1)?,
            },
            generation: se_types::Generation::new(1)?,
            kind: crate::HostKind::Standalone,
            listener_port: None,
            api: se_types::API_VERSION,
            package_version: "0.1.3".into(),
            image_sha256: se_types::Sha256::from_bytes([7; 32]),
        };
        let Err(err) = decode_challenge(payload.as_bytes(), &endpoint) else {
            return Err(SeError::invalid(
                "challenge decode",
                "a typed refusal error instead of a challenge",
            ));
        };
        assert!(matches!(
            err.body.detail(),
            se_types::Detail::IpcUnavailable(_)
        ));
        assert!(err.to_string().contains("non-elevated user session"));
        Ok(())
    }
}
