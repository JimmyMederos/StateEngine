use super::{RemoteHostId, RemoteScope};
use crate::{ApiVersion, Generation, RemoteDeviceId, RemoteGrantId, UnixMicros};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct RemoteInstanceId(pub [u8; 16]);

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteHello {
    pub protocol: ApiVersion,
    pub host: RemoteHostId,
    pub grant: RemoteGrantId,
    pub device: RemoteDeviceId,
    pub authority_revision: u64,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteReady {
    pub protocol: ApiVersion,
    pub host: RemoteHostId,
    pub instance: RemoteInstanceId,
    pub generation: Generation,
    pub grant: RemoteGrantId,
    pub authority_revision: u64,
    pub scope: RemoteScope,
    pub expires_at: UnixMicros,
}

/// The Upgrade reply header in which a host names what it supports beyond the
/// base protocol. A host that predates it sends none, and one connection ends
/// when either side sends a request the other does not know, so a source asks
/// for nothing that is not named here.
pub const REMOTE_CAPABILITIES_HEADER: &str = "x-stateengine-capabilities";
pub const REMOTE_APPROVALS: &str = "remote.approvals";
pub const REMOTE_HELPER_NOTICE: &str = "remote.helper_notice";

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RemoteCapabilities {
    pub approvals: bool,
    pub helper_notice: bool,
}
impl RemoteCapabilities {
    /// What this version supports, as the header names it.
    pub const HEADER_VALUE: &str = "remote.approvals,remote.helper_notice";

    /// Names from a newer host that this version does not know are skipped.
    pub fn parse(header: &str) -> Self {
        let mut known = Self::default();
        for name in header.split(',').map(str::trim) {
            match name {
                REMOTE_APPROVALS => known.approvals = true,
                REMOTE_HELPER_NOTICE => known.helper_notice = true,
                _ => (),
            }
        }
        known
    }
}
