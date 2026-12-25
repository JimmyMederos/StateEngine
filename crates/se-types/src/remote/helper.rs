//! How a temporary helper that an agent started on a paired machine ended.
//! Asking is a read: it changes nothing on that machine.
use super::{RemoteResponse, RemoteTarget};
use crate::{Read, RetirementReason, SessionId, terminal};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Longest completion notice one machine passes to another.
pub const REMOTE_HELPER_NOTICE_BYTES: usize = 8 * 1024;

/// A completion notice as machines pass it on: escaped, and cut to the limit
/// with the mark of the cut inside it. Both ends do this, and the second time
/// changes nothing.
pub fn remote_helper_notice(notice: &str) -> String {
    const CUT: &str = "...";
    let clean = terminal::text(notice);
    if clean.len() <= REMOTE_HELPER_NOTICE_BYTES {
        return clean.into_owned();
    }
    terminal::preview_text(&clean, REMOTE_HELPER_NOTICE_BYTES - CUT.len(), CUT)
}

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

#[cfg(test)]
mod tests {
    use super::{REMOTE_HELPER_NOTICE_BYTES, remote_helper_notice};

    #[test]
    fn a_notice_is_cut_once_however_many_machines_pass_it_on() {
        // The limit falls at every place inside a character of several bytes.
        for lead in 0..4 {
            let long = "x".repeat(lead) + &"\u{1f980}".repeat(REMOTE_HELPER_NOTICE_BYTES);
            let sent = remote_helper_notice(&long);
            assert!(sent.len() <= REMOTE_HELPER_NOTICE_BYTES, "{lead}");
            assert!(sent.ends_with("\u{1f980}..."), "{lead}");
            assert_eq!(remote_helper_notice(&sent), sent, "{lead}");
        }
        let whole = "x".repeat(REMOTE_HELPER_NOTICE_BYTES);
        assert_eq!(remote_helper_notice(&whole), whole);
    }
}
