//! What a session derives from its own identity. The provider conversation
//! reference a fresh launch records before its provider names its own (any
//! other reference reopens a saved conversation, so the store can tell a fresh
//! launch from a resume by the preparation alone), and the records it keys to
//! itself, such as its capture source.
use crate::contract::Provider;
use se_types::SessionId;
use sha2::{Digest, Sha256};

/// The purpose a session's capture source is derived for.
pub const CAPTURE_SOURCE: &str = "capture-source";

/// The UUIDv7 parts of the record `session` derives for `purpose`: the
/// session's own timestamp and a digest of the session, so a record not yet
/// written still names its session. None for a noncanonical session identity.
pub fn session_record_parts(
    session: &SessionId,
    purpose: &str,
) -> se_types::Result<Option<(u64, [u8; 10])>> {
    Ok(session
        .canonical_bytes()?
        .map(|seed| derived_parts(seed, purpose.as_bytes())))
}

/// UUIDv7 parts derived from another canonical identity: its timestamp and a
/// digest of it with `salt`.
pub fn derived_parts(seed: [u8; 16], salt: &[u8]) -> (u64, [u8; 10]) {
    let mut time = [0; 8];
    time[2..].copy_from_slice(&seed[..6]);
    let digest = Sha256::new()
        .chain_update(seed)
        .chain_update(salt)
        .finalize();
    let mut random = [0; 10];
    random.copy_from_slice(&digest[..10]);
    (u64::from_be_bytes(time), random)
}

pub const CODEX_PENDING: &str = "se-codex-pending:";
pub const GRAPT_PENDING: &str = "se-secode-pending:";
pub const ACP_PENDING: &str = "se-acp-pending:";

/// The reference a fresh launch of `session` on `provider` records.
pub fn fresh_reference(provider: Provider, session: &SessionId) -> String {
    match provider {
        Provider::Codex => format!("{CODEX_PENDING}{session}"),
        Provider::Acp => format!("{ACP_PENDING}{session}"),
        Provider::Grapt => format!("{GRAPT_PENDING}{session}"),
        Provider::Claude => session.as_str()[SessionId::PREFIX.len()..].into(),
    }
}
