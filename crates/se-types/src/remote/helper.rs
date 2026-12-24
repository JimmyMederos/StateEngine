//! How a temporary helper that an agent started on a paired machine ended.
//! Asking is a read: it changes nothing on that machine.
use super::{RemoteResponse, RemoteTarget};
use crate::{Read, RetirementReason, SessionId};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Longest completion notice one machine passes to another.
pub const REMOTE_HELPER_NOTICE_BYTES: usize = 8 * 1024;

/// Names one session that this same agent's `remote.delegate` started.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteHelperOutcome {
    pub target: RemoteTarget,
    pub session: SessionId,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum RemoteHelperState {
    /// Not retired yet, so its work may still go on.
    Running,
    Ended {
        reason: RetirementReason,
        /// What that machine told its own Owner about the ending, cut to
        /// `REMOTE_HELPER_NOTICE_BYTES`.
        notice: Read<String>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteHelperOutcomeBody {
    pub target: RemoteTarget,
    pub session: SessionId,
    /// `absent` when that machine recorded no such helper for this caller.
    pub helper: Read<RemoteHelperState>,
}
pub type RemoteHelperOutcomeResult = RemoteResponse<RemoteHelperOutcomeBody>;
impl RemoteHelperOutcomeResult {
    pub const SCHEMA: &str = "stateengine.remote-helper-outcome/v1";
}
